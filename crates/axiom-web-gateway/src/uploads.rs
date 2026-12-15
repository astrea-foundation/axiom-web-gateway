//! Original file bytes live only in bounded, expiring enclave memory.
mod cache;
use anyhow::{Context, Result, ensure};
use axiom_web_gateway_core::inference::{ChatRole, FileContent, ImageContent, InferenceRequest};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

pub(super) const CHUNK: usize = 256 * 1024;
const ACCOUNT_BYTES: usize = 128 * 1024 * 1024;
const TOTAL_BYTES: usize = 256 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Begin {
    pub target_request_id: String,
    pub model: String,
    pub kind: String,
    pub name: String,
    pub mime_type: String,
    pub length: usize,
    pub sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub upload_id: String,
    pub message_index: usize,
    pub preview_rank: Option<u16>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageReference {
    pub id: String,
    pub upload_id: String,
}
pub struct ImageReferences {
    pub images: Vec<(String, ImageContent)>,
    _capacity: Vec<OwnedSemaphorePermit>,
}
struct Upload {
    account: String,
    session: String,
    request: Begin,
    expires: u64,
    bytes: Zeroizing<Vec<u8>>,
    sealed: bool,
    cache_on_attach: Option<String>,
    capacity: OwnedSemaphorePermit,
}
pub struct Uploads {
    pending: BTreeMap<String, Upload>,
    capacity: Arc<Semaphore>,
    images: cache::Images,
}
pub struct Attachments {
    pub previews: Vec<Preview>,
    _capacity: Vec<OwnedSemaphorePermit>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preview {
    pub message: usize,
    pub image: usize,
    pub rank: u16,
}
impl Default for Uploads {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            capacity: Arc::new(Semaphore::new(TOTAL_BYTES)),
            images: cache::Images::default(),
        }
    }
}
impl Uploads {
    pub fn prune(&mut self, now: u64) {
        self.pending.retain(|_, u| u.expires > now);
        self.images.prune(now);
    }
    // A cached copy must never prevent idle session reclamation.
    pub fn has_session(&self, session: &str) -> bool {
        self.pending
            .values()
            .any(|upload| upload.session == session)
    }
    pub fn discard_session(&mut self, session: &str) {
        self.pending.retain(|_, upload| upload.session != session);
        self.images.discard(session);
    }
    pub fn begin(
        &mut self,
        account: &str,
        session: &str,
        request: Begin,
        now: u64,
        session_expiry: u64,
    ) -> Result<String> {
        self.prune(now);
        ensure!(
            request.target_request_id.len() == 32
                && hex::decode(&request.target_request_id)?.len() == 16,
            "invalid upload target"
        );
        ensure!(
            !request.model.is_empty()
                && request.model.len() <= 256
                && !request.model.chars().any(char::is_control),
            "invalid upload model"
        );
        ensure!(
            request.sha256.len() == 64 && hex::decode(&request.sha256)?.len() == 32,
            "invalid upload digest"
        );
        let max = match request.kind.as_str() {
            "image" => {
                ensure!(
                    ["image/png", "image/jpeg", "image/gif", "image/webp"]
                        .contains(&request.mime_type.as_str()),
                    "invalid image type"
                );
                20 * 1024 * 1024
            }
            "file" => {
                ensure!(
                    axiom_web_gateway_core::inference::FILE_MIME_TYPES
                        .contains(&request.mime_type.as_str()),
                    "invalid file type"
                );
                10 * 1024 * 1024
            }
            _ => anyhow::bail!("invalid upload kind"),
        };
        ensure!(
            !request.name.is_empty()
                && request.name.len() <= 512
                && !request.name.chars().any(char::is_control),
            "invalid file name"
        );
        ensure!(
            request.length > 0 && request.length <= max,
            "invalid upload length"
        );
        let account_uploads = self.pending.values().filter(|u| u.account == account);
        let pending = account_uploads
            .clone()
            .map(|u| u.request.length)
            .sum::<usize>();
        ensure!(
            account_uploads.clone().count() < 64 && pending + request.length <= ACCOUNT_BYTES,
            "upload account capacity reached"
        );
        ensure!(
            self.pending
                .values()
                .map(|u| u.request.length)
                .sum::<usize>()
                + request.length
                <= TOTAL_BYTES
                && self.pending.len() < 1024,
            "upload capacity reached"
        );
        self.images
            .reserve_active(account, pending, request.length, &self.capacity);
        let id = hex::encode(rand::random::<[u8; 16]>());
        let capacity = self
            .capacity
            .clone()
            .try_acquire_many_owned(u32::try_from(request.length)?)
            .context("upload memory capacity reached")?;
        self.pending.insert(
            id.clone(),
            Upload {
                account: account.into(),
                session: session.into(),
                request,
                expires: (now + 300).min(session_expiry),
                bytes: Zeroizing::new(Vec::new()),
                sealed: false,
                cache_on_attach: None,
                capacity,
            },
        );
        Ok(id)
    }
    // Used under the same lock as begin, only for the freshly allocated ID.
    pub fn offer_image(&mut self, id: &str, handle: Option<&str>) -> Result<(String, bool)> {
        let upload = self.pending.get_mut(id).context("missing upload")?;
        ensure!(
            upload.request.kind == "image" && !upload.sealed && upload.bytes.is_empty(),
            "invalid reuse target"
        );
        if let Some(handle) = handle
            && self.images.restore(handle, upload)
        {
            return Ok((handle.to_owned(), true));
        }
        let handle = hex::encode(rand::random::<[u8; 16]>());
        upload.cache_on_attach = Some(handle.clone());
        Ok((handle, false))
    }

    #[allow(clippy::too_many_arguments)] // Explicit account/session binding on every chunk.
    pub fn chunk(
        &mut self,
        account: &str,
        session: &str,
        id: &str,
        offset: usize,
        data: &str,
        final_chunk: bool,
        now: u64,
    ) -> Result<()> {
        ensure!(data.len() <= CHUNK.div_ceil(3) * 4, "invalid chunk size");
        let bytes = Zeroizing::new(STANDARD.decode(data)?);
        ensure!(STANDARD.encode(&*bytes) == data, "invalid upload encoding");
        self.append(account, session, id, offset, &bytes, final_chunk, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        account: &str,
        session: &str,
        id: &str,
        offset: usize,
        bytes: &[u8],
        final_chunk: bool,
        now: u64,
    ) -> Result<()> {
        self.prune(now);
        let upload = self.pending.get_mut(id).context("unknown upload")?;
        ensure!(
            upload.account == account && upload.session == session,
            "upload not owned by session"
        );
        ensure!(
            !upload.sealed
                && offset == upload.bytes.len()
                && !bytes.is_empty()
                && bytes.len() <= CHUNK
                && bytes.len() <= upload.request.length - upload.bytes.len(),
            "invalid upload chunk"
        );
        if upload.bytes.is_empty() {
            // One allocation, charged at the declared length, even for a short
            // final chunk. Do not retain spare Vec capacity in the cache.
            upload.bytes.reserve_exact(upload.request.length);
        }
        upload.bytes.extend_from_slice(bytes);
        if final_chunk {
            if upload.bytes.len() != upload.request.length
                || hex::encode(Sha256::digest(&*upload.bytes)) != upload.request.sha256
            {
                self.pending.remove(id);
                anyhow::bail!("upload digest or length mismatch");
            }
            upload.sealed = true;
        }
        Ok(())
    }
    pub fn discard(&mut self, account: &str, session: &str, target: &str) -> bool {
        let before = self.pending.len();
        self.pending.retain(|_, u| {
            !(u.account == account && u.session == session && u.request.target_request_id == target)
        });
        before != self.pending.len()
    }
    pub fn attach(
        &mut self,
        account: &str,
        session: &str,
        target: &str,
        bindings: &[Binding],
        request: &mut InferenceRequest,
        now: u64,
    ) -> Result<Attachments> {
        self.prune(now);
        ensure!(bindings.len() <= 64, "too many upload bindings");
        let mut seen = std::collections::BTreeSet::new();
        for binding in bindings {
            ensure!(seen.insert(&binding.upload_id), "duplicate upload binding");
            let upload = self
                .pending
                .get(&binding.upload_id)
                .context("unknown upload")?;
            ensure!(
                upload.account == account
                    && upload.session == session
                    && upload.request.target_request_id == target
                    && upload.request.model == request.model
                    && (binding.preview_rank.is_none() || upload.request.kind == "image")
                    && upload.sealed,
                "upload binding rejected"
            );
            ensure!(
                request
                    .messages
                    .get(binding.message_index)
                    .is_some_and(|m| m.role == ChatRole::User),
                "invalid upload message"
            );
        }
        let mut capacity = Vec::new();
        let mut previews = Vec::new();
        for binding in bindings {
            let mut upload = self
                .pending
                .remove(&binding.upload_id)
                .context("unknown upload")?;
            let message = &mut request.messages[binding.message_index];
            let data = STANDARD.encode(&*upload.bytes);
            if upload.request.kind == "image" {
                if let Some(rank) = binding.preview_rank {
                    previews.push(Preview {
                        message: binding.message_index,
                        image: message.images.len(),
                        rank,
                    });
                }
                if upload.cache_on_attach.is_some() {
                    let pending = self
                        .pending
                        .values()
                        .filter(|u| u.account == account)
                        .map(|u| u.request.length)
                        .sum();
                    self.images.remember(&mut upload, &self.capacity, pending);
                }
                message.images.push(ImageContent {
                    mime_type: upload.request.mime_type,
                    data,
                });
            } else {
                message.files.push(FileContent {
                    name: upload.request.name,
                    mime_type: upload.request.mime_type,
                    data,
                });
            }
            capacity.push(upload.capacity);
        }
        request.validate()?;
        Ok(Attachments {
            previews,
            _capacity: capacity,
        })
    }
    pub fn image_references(
        &mut self,
        account: &str,
        session: &str,
        target: &str,
        model: &str,
        references: &[ImageReference],
        now: u64,
    ) -> Result<ImageReferences> {
        self.prune(now);
        ensure!(
            references.len() <= 5,
            "at most five image references required"
        );
        let mut ids = std::collections::BTreeSet::new();
        let mut uploads = std::collections::BTreeSet::new();
        for reference in references {
            ensure!(
                !reference.id.is_empty()
                    && reference.id.len() <= 128
                    && !reference.id.chars().any(char::is_control)
                    && ids.insert(&reference.id)
                    && uploads.insert(&reference.upload_id),
                "invalid image reference identity"
            );
            let upload = self
                .pending
                .get(&reference.upload_id)
                .context("unknown image upload")?;
            ensure!(
                upload.account == account
                    && upload.session == session
                    && upload.request.target_request_id == target
                    && upload.request.model == model
                    && upload.request.kind == "image"
                    && upload.sealed,
                "image reference binding rejected"
            );
        }
        let mut images = Vec::new();
        let mut capacity = Vec::new();
        for reference in references {
            let upload = self
                .pending
                .remove(&reference.upload_id)
                .context("unknown image upload")?;
            capacity.push(upload.capacity);
            images.push((
                reference.id.clone(),
                ImageContent {
                    mime_type: upload.request.mime_type,
                    data: STANDARD.encode(&*upload.bytes),
                },
            ));
        }
        Ok(ImageReferences {
            images,
            _capacity: capacity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_web_gateway_core::inference::{ChatMessage, ChatRole};

    #[test]
    fn five_lossless_2k_references_fit_the_bounded_account_upload_pool() {
        let mut uploads = Uploads::default();
        for _ in 0..5 {
            let mut request = begin(&[1]);
            request.kind = "image".into();
            request.mime_type = "image/png".into();
            request.length = 20 * 1024 * 1024;
            uploads.begin("a", "s", request, 100, 900).unwrap();
        }
        assert_eq!(uploads.pending.len(), 5);
        let mut request = begin(&[1]);
        request.kind = "image".into();
        request.mime_type = "image/png".into();
        request.length = 20 * 1024 * 1024 + 1;
        assert!(uploads.begin("a", "s", request, 100, 900).is_err());
    }
    #[test]
    fn image_references_preserve_order_and_reject_cross_owner_session_target_and_replay() {
        // Upload transport fixtures; native verification and decoding remain separate gates.
        let mut uploads = Uploads::default();
        let target = "ab".repeat(16);
        let mut refs = Vec::new();
        for i in 0..5 {
            let bytes = vec![i + 1];
            let mut request = begin(&bytes);
            request.kind = "image".into();
            request.mime_type = "image/png".into();
            let id = uploads.begin("a", "s", request, 100, 900).unwrap();
            uploads
                .chunk("a", "s", &id, 0, &STANDARD.encode(bytes), true, 100)
                .unwrap();
            refs.push(ImageReference {
                id: format!("ref-{i}"),
                upload_id: id,
            });
        }
        refs.reverse();
        for (account, session, request, model) in [
            ("b", "s", target.as_str(), "model"),
            ("a", "other", target.as_str(), "model"),
            ("a", "s", "different", "model"),
            ("a", "s", target.as_str(), "other"),
        ] {
            assert!(
                uploads
                    .image_references(account, session, request, model, &refs, 100)
                    .is_err()
            );
        }
        let result = uploads
            .image_references("a", "s", &target, "model", &refs, 100)
            .unwrap();
        assert_eq!(
            result
                .images
                .iter()
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>(),
            ["ref-4", "ref-3", "ref-2", "ref-1", "ref-0"]
        );
        assert_eq!(result.images[0].1.data, STANDARD.encode([5]));
        assert!(
            uploads
                .image_references("a", "s", &target, "model", &refs, 100)
                .is_err()
        );
    }
    #[test]
    fn image_references_reject_six_inputs() {
        let mut uploads = Uploads::default();
        let refs = (0..6)
            .map(|i| ImageReference {
                id: format!("ref-{i}"),
                upload_id: format!("upload-{i}"),
            })
            .collect::<Vec<_>>();
        assert!(
            uploads
                .image_references("a", "s", &"ab".repeat(16), "model", &refs, 100)
                .is_err()
        );
    }
    fn begin(bytes: &[u8]) -> Begin {
        Begin {
            target_request_id: "ab".repeat(16),
            model: "model".into(),
            kind: "file".into(),
            name: "file.txt".into(),
            mime_type: "text/plain".into(),
            length: bytes.len(),
            sha256: hex::encode(Sha256::digest(bytes)),
        }
    }
    #[test]
    fn chunks_are_ordered_owned_bounded_and_digest_checked() {
        let mut uploads = Uploads::default();
        let id = uploads
            .begin("a", "s", begin(b"original"), 100, 900)
            .unwrap();
        assert!(uploads.chunk("b", "s", &id, 0, "b3Jp", false, 100).is_err());
        assert!(
            uploads
                .chunk("a", "other", &id, 0, "b3Jp", false, 100)
                .is_err()
        );
        assert!(uploads.chunk("a", "s", &id, 3, "b3Jp", false, 100).is_err());
        uploads.chunk("a", "s", &id, 0, "b3Jp", false, 100).unwrap();
        assert!(uploads.chunk("a", "s", &id, 0, "b3Jp", false, 100).is_err());
        uploads
            .chunk("a", "s", &id, 3, "Z2luYWw=", true, 100)
            .unwrap();
        assert!(uploads.chunk("a", "s", &id, 8, "eA==", true, 100).is_err());
        assert!(!uploads.discard("b", "s", &"ab".repeat(16)));
        assert!(uploads.discard("a", "s", &"ab".repeat(16)));
        let bad = uploads.begin("a", "s", begin(b"good"), 100, 900).unwrap();
        assert!(
            uploads
                .chunk("a", "s", &bad, 0, "YmFkIQ==", true, 100)
                .is_err()
        );
        assert!(!uploads.pending.contains_key(&bad));
        let expired = uploads.begin("a", "s", begin(b"x"), 100, 900).unwrap();
        assert!(
            uploads
                .chunk("a", "s", &expired, 0, "eA==", true, 401)
                .is_err()
        );
        let mut oversized = begin(b"x");
        oversized.length = 10 * 1024 * 1024 + 1;
        assert!(uploads.begin("a", "s", oversized, 100, 900).is_err());
    }
    #[test]
    fn attaching_requires_exact_request_model_user_and_one_use() {
        let mut uploads = Uploads::default();
        let id = uploads
            .begin("a", "s", begin(b"original"), 100, 900)
            .unwrap();
        let mut request =
            serde_json::from_value::<axiom_web_gateway_core::openai_compat::ChatCompletionRequest>(
                serde_json::json!({"model":"model","messages":[{"role":"user","content":"hello"}]}),
            )
            .unwrap()
            .into_domain(axiom_web_gateway_core::openai_compat::CompatMode::Strict)
            .unwrap()
            .request;
        let binding = vec![Binding {
            upload_id: id.clone(),
            message_index: 0,
            preview_rank: None,
        }];
        assert!(
            uploads
                .attach("a", "s", &"ab".repeat(16), &binding, &mut request, 100)
                .is_err()
        );
        uploads
            .chunk("a", "s", &id, 0, "b3JpZ2luYWw=", true, 100)
            .unwrap();
        assert!(
            uploads
                .attach("a", "s", &"cd".repeat(16), &binding, &mut request, 100)
                .is_err()
        );
        request.model = "other".into();
        assert!(
            uploads
                .attach("a", "s", &"ab".repeat(16), &binding, &mut request, 100)
                .is_err()
        );
        request.model = "model".into();
        request.messages = vec![ChatMessage::text(ChatRole::Assistant, "hello")];
        assert!(
            uploads
                .attach("a", "s", &"ab".repeat(16), &binding, &mut request, 100)
                .is_err()
        );
        request.messages = vec![ChatMessage::text(ChatRole::User, "hello")];
        uploads
            .attach("a", "s", &"ab".repeat(16), &binding, &mut request, 100)
            .unwrap();
        assert_eq!(request.messages[0].files[0].data, "b3JpZ2luYWw=");
        assert!(
            uploads
                .attach("a", "s", &"ab".repeat(16), &binding, &mut request, 100)
                .is_err()
        );
    }

    fn image_begin(bytes: &[u8], target: &str) -> Begin {
        let mut request = begin(bytes);
        request.kind = "image".into();
        request.mime_type = "image/png".into();
        request.target_request_id = target.into();
        request
    }

    fn attach_image(
        uploads: &mut Uploads,
        id: String,
        target: &str,
        now: u64,
    ) -> Result<InferenceRequest> {
        let mut request = InferenceRequest::streaming(
            "model",
            vec![ChatMessage::text(ChatRole::User, "look")],
            vec![],
        );
        let attachments = uploads.attach(
            "a",
            "s",
            target,
            &[Binding {
                upload_id: id,
                message_index: 0,
                preview_rank: Some(3),
            }],
            &mut request,
            now,
        )?;
        assert_eq!(
            attachments.previews,
            vec![Preview {
                message: 0,
                image: 0,
                rank: 3
            }]
        );
        Ok(request)
    }

    fn store_image(uploads: &mut Uploads, bytes: &[u8], now: u64) -> String {
        let target = "1a".repeat(16);
        let id = uploads
            .begin("a", "s", image_begin(bytes, &target), now, 900)
            .unwrap();
        let (handle, reused) = uploads.offer_image(&id, None).unwrap();
        assert!(!reused);
        for (index, part) in bytes.chunks(CHUNK).enumerate() {
            let offset = index * CHUNK;
            uploads
                .append(
                    "a",
                    "s",
                    &id,
                    offset,
                    part,
                    offset + part.len() == bytes.len(),
                    now,
                )
                .unwrap();
        }
        let request = attach_image(uploads, id, &target, now).unwrap();
        assert_eq!(request.messages[0].images[0].data, STANDARD.encode(bytes));
        assert!(!uploads.has_session("s"));
        handle
    }

    #[test]
    fn binary_image_reuse_preserves_independent_bindings_and_releases_capacity() {
        let mut uploads = Uploads::default();
        let mut bytes = vec![1; CHUNK + 7];
        bytes[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        let handle = store_image(&mut uploads, &bytes, 100);
        assert_eq!(
            uploads.capacity.available_permits(),
            TOTAL_BYTES - bytes.len()
        );
        let one = "22".repeat(16);
        let two = "33".repeat(16);
        let a = uploads
            .begin("a", "s", image_begin(&bytes, &one), 101, 900)
            .unwrap();
        let b = uploads
            .begin("a", "s", image_begin(&bytes, &two), 101, 900)
            .unwrap();
        assert_ne!(a, b);
        assert!(uploads.offer_image(&a, Some(&handle)).unwrap().1);
        assert!(uploads.offer_image(&b, Some(&handle)).unwrap().1);
        assert!(uploads.discard("a", "s", &one));
        assert!(attach_image(&mut uploads, b.clone(), &one, 102).is_err());
        let copy = attach_image(&mut uploads, b.clone(), &two, 102).unwrap();
        assert_eq!(copy.messages[0].images[0].data, STANDARD.encode(&bytes));
        assert!(attach_image(&mut uploads, b, &two, 103).is_err());
        uploads.discard_session("s");
        assert_eq!(uploads.capacity.available_permits(), TOTAL_BYTES);
    }

    #[test]
    fn reuse_miss_is_a_fresh_upload_with_session_model_content_and_expiry_checks() {
        let mut uploads = Uploads::default();
        let bytes = b"\x89PNG\r\n\x1a\nfixture";
        let handle = store_image(&mut uploads, bytes, 100);
        let target = "aa".repeat(16);
        for (owner, session, model, content, now) in [
            ("a", "t", "model", bytes.as_slice(), 101),
            ("b", "s", "model", bytes, 101),
            ("a", "s", "other", bytes, 101),
            ("a", "s", "model", b"\x89PNG\r\n\x1a\nchanged", 101),
            ("a", "s", "model", bytes, 400),
        ] {
            let mut req = image_begin(content, &target);
            req.model = model.into();
            let id = uploads.begin(owner, session, req, now, 900).unwrap();
            let (fresh, reused) = uploads.offer_image(&id, Some(&handle)).unwrap();
            assert!(!reused);
            assert_ne!(fresh, handle);
            uploads
                .append(owner, session, &id, 0, content, true, now)
                .unwrap();
            assert!(uploads.discard(owner, session, &target));
        }
        assert_eq!(uploads.capacity.available_permits(), TOTAL_BYTES);
    }

    #[test]
    fn cache_eviction_and_partial_cancellation_leave_no_live_upload() {
        let mut uploads = Uploads::default();
        let bytes = b"\x89PNG\r\n\x1a\nfixture";
        let handle = store_image(&mut uploads, bytes, 100);
        for n in 0..16u8 {
            let mut source = bytes.to_vec();
            source.push(n);
            store_image(&mut uploads, &source, 100);
        }
        let target = "ff".repeat(16);
        let id = uploads
            .begin("a", "s", image_begin(bytes, &target), 110, 900)
            .unwrap();
        assert!(!uploads.offer_image(&id, Some(&handle)).unwrap().1);
        uploads
            .append("a", "s", &id, 0, &bytes[..3], false, 110)
            .unwrap();
        assert!(uploads.discard("a", "s", &target));
        assert!(!uploads.has_session("s"));
        uploads.prune(400);
        assert_eq!(uploads.capacity.available_permits(), TOTAL_BYTES);
    }

    #[test]
    fn active_uploads_reclaim_cache_space_and_never_extend_the_session() {
        let mut uploads = Uploads::default();
        let bytes = b"\x89PNG\r\n\x1a\nfixture";
        uploads.capacity = Arc::new(Semaphore::new(2 * bytes.len()));
        let handle = store_image(&mut uploads, bytes, 100);
        let first = "12".repeat(16);
        let second = "23".repeat(16);
        uploads
            .begin("a", "s", image_begin(bytes, &first), 101, 900)
            .unwrap();
        let id = uploads
            .begin("a", "s", image_begin(bytes, &second), 101, 900)
            .unwrap();
        assert!(!uploads.offer_image(&id, Some(&handle)).unwrap().1);
        uploads.discard_session("s");
        assert_eq!(uploads.capacity.available_permits(), 2 * bytes.len());
        let id = uploads
            .begin("a", "s", image_begin(bytes, &first), 110, 120)
            .unwrap();
        uploads.offer_image(&id, None).unwrap();
        uploads.append("a", "s", &id, 0, bytes, true, 110).unwrap();
        attach_image(&mut uploads, id, &first, 110).unwrap();
        uploads.prune(120);
        assert_eq!(uploads.capacity.available_permits(), 2 * bytes.len());
    }
}

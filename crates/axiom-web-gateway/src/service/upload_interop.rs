//! Local compatibility test. The SDK and Rust exchange EHBP frames over
//! subprocess pipes. No network listener, real accounts or provider traffic.
use super::{CompatMode, Envelope, Identity, Operation, PROTOCOL, Value, json};
use crate::uploads::{CHUNK, Uploads};
use sha2::{Digest as _, Sha256};
use std::{
    io::{BufRead as _, BufReader, Write as _},
    process::{Command, Stdio},
};
use std::{sync::Arc, time::Instant};
use tokio::sync::{Barrier, Mutex};

#[test]
#[ignore = "requires the built SDK and pnpm dependencies"]
fn upload_original_reuse_expiry_cancel_and_legacy() {
    let (_, model, fixture) = super::failure_tests::vision_fixture();
    let original = &fixture.messages[0].images[0];
    let identity = Identity::generate();
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/test/upload-peer.mjs");
    let mut child = Command::new("node")
        .arg(script)
        .arg(&identity.public_hex)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = BufReader::new(child.stdout.take().unwrap());
    writeln!(input, "{}", original.data).unwrap();

    let mut peer = Peer {
        clock: 10,
        ..Default::default()
    };
    for line in output.lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let (plaintext, mut reply) = identity
            .open(
                request["encapsulated"].as_str().unwrap(),
                &hex::decode(request["body"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
        let mut envelope = Envelope::decode(&plaintext).unwrap();
        assert_eq!(envelope.protocol, PROTOCOL);
        assert_eq!(envelope.session_id.as_deref(), Some("fixture"));
        let payload = envelope.rpc_payload().unwrap();
        let data = peer.receive(payload, &model.id, original);
        let frame = reply.frame(&data).unwrap();
        writeln!(
            input,
            "{}",
            json!({"nonce":reply.nonce_hex,"body":hex::encode(frame)})
        )
        .unwrap();
    }
    assert!(child.wait().unwrap().success());
    let Peer {
        bindings,
        hits,
        binary,
        legacy,
        aborted,
        length,
        ..
    } = peer;
    assert_eq!(hits, [false, true, false]);
    assert_eq!(bindings.len(), 4);
    assert_eq!(aborted, 1);
    assert_eq!(legacy, length.div_ceil(CHUNK));
    assert_ne!(length % CHUNK, 0);
    let chunks: Vec<_> = (0..length)
        .step_by(CHUNK)
        .map(|start| (length - start).min(CHUNK))
        .collect();
    assert_eq!(binary, [chunks.clone(), chunks, vec![CHUNK]].concat());
    println!("Image {length} B, {legacy} chunks, binary lengths {binary:?}, reuse hits {hits:?}");
}

#[derive(Default)]
struct Peer {
    uploads: Uploads,
    clock: u64,
    bindings: Vec<String>,
    hits: Vec<bool>,
    binary: Vec<usize>,
    legacy: usize,
    aborted: usize,
    length: usize,
}
impl Peer {
    fn receive(
        &mut self,
        payload: super::RpcPayload,
        model: &str,
        original: &axiom_web_gateway_core::inference::ImageContent,
    ) -> Value {
        match payload.operation {
            Operation::UploadBegin {
                upload,
                reuse_image,
                image_handle,
            } => {
                assert_eq!(upload.model, model);
                self.length = upload.length;
                let id = self
                    .uploads
                    .begin("qa", "fixture", upload, self.clock, 1000)
                    .unwrap();
                if reuse_image {
                    let (handle, hit) = self
                        .uploads
                        .offer_image(&id, image_handle.as_deref())
                        .unwrap();
                    self.hits.push(hit);
                    json!({"upload_id":id,"image_handle":handle,"reused":hit})
                } else {
                    json!({"upload_id":id})
                }
            }
            Operation::UploadBinary {
                upload_id,
                offset,
                data,
                final_chunk,
                ..
            } => {
                self.binary.push(data.len());
                self.uploads
                    .append(
                        "qa",
                        "fixture",
                        &upload_id,
                        offset,
                        &data,
                        final_chunk,
                        self.clock,
                    )
                    .unwrap();
                json!({"stored":true})
            }
            Operation::UploadChunk {
                upload_id,
                offset,
                data,
                final_chunk,
            } => {
                self.legacy += 1;
                self.uploads
                    .chunk(
                        "qa",
                        "fixture",
                        &upload_id,
                        offset,
                        &data,
                        final_chunk,
                        self.clock,
                    )
                    .unwrap();
                json!({"stored":true})
            }
            Operation::UploadAbort { target_request_id } => {
                assert!(self.uploads.discard("qa", "fixture", &target_request_id));
                assert!(!self.uploads.has_session("fixture"));
                self.aborted += 1;
                json!({})
            }
            Operation::Infer {
                request,
                uploads: ids,
                active_turn_start,
            } => {
                let domain = (*request).into_domain(CompatMode::Strict).unwrap().request;
                self.check_binding(
                    domain,
                    &payload.request_id,
                    &ids,
                    active_turn_start,
                    original,
                );
                json!({"attached":true})
            }
            _ => panic!("unexpected fixture operation"),
        }
    }
    fn check_binding(
        &mut self,
        mut domain: super::InferenceRequest,
        request_id: &str,
        ids: &[crate::uploads::Binding],
        active_turn_start: Option<usize>,
        original: &axiom_web_gateway_core::inference::ImageContent,
    ) {
        assert_eq!(ids.len(), 1);
        assert!(!self.bindings.contains(&ids[0].upload_id));
        self.bindings.push(ids[0].upload_id.clone());
        let attached = self
            .uploads
            .attach("qa", "fixture", request_id, ids, &mut domain, self.clock)
            .unwrap();
        let row = &domain.messages[0];
        assert_eq!(row.images.len(), 1);
        // Keep the two large Base64 bodies out of failure diagnostics.
        assert!(row.images[0].data.eq(&original.data), "bound image changed");
        assert_eq!(row.images[0].mime_type, original.mime_type);
        if self.bindings.len() == 1 {
            self.clock += 240;
        }
        if self.bindings.len() == 2 {
            assert_eq!(active_turn_start, Some(1));
            assert_eq!(attached.previews.len(), 1);
            assert_eq!(attached.previews[0].rank, 0);
            self.clock += 61; // A reuse hit must not extend the original deadline.
        } else {
            assert!(attached.previews.is_empty());
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "local synthetic image load with the shared upload mutex"]
async fn concurrent_sessions_upload_and_reuse_originals() {
    use crate::uploads::{Begin, Binding};
    use axiom_web_gateway_core::inference::{ChatMessage, ChatRole, InferenceRequest};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let (_, model, fixture) = super::failure_tests::vision_fixture();
    let original = &fixture.messages[0].images[0];
    let png = Arc::new(STANDARD.decode(&original.data).unwrap());
    let digest = hex::encode(Sha256::digest(&*png));
    let uploads = Arc::new(Mutex::new(Uploads::default()));
    let start = Arc::new(Barrier::new(4));
    let mut workers = tokio::task::JoinSet::new();
    for worker in 0..4 {
        let (uploads, start, bytes) = (uploads.clone(), start.clone(), png.clone());
        let (model, digest) = (model.id.clone(), digest.clone());
        workers.spawn(async move {
            let session = format!("local-{worker}");
            let mut handle = None;
            let mut samples = vec![];
            start.wait().await;
            for index in 0..6 {
                let target = format!("{worker:016x}{index:016x}");
                let request = Begin {
                    target_request_id: target.clone(),
                    model: model.clone(),
                    kind: "image".into(),
                    name: "sample.png".into(),
                    mime_type: "image/png".into(),
                    length: bytes.len(),
                    sha256: digest.clone(),
                };
                let started = Instant::now();
                let (id, reusable, hit) = {
                    let mut store = uploads.lock().await;
                    let id = store
                        .begin("qa", &session, request, 10 + index, 900)
                        .unwrap();
                    let (key, hit) = store.offer_image(&id, handle.as_deref()).unwrap();
                    (id, key, hit)
                };
                assert_eq!(hit, index != 0);
                handle = Some(reusable);
                if !hit {
                    for (n, chunk) in bytes.chunks(CHUNK).enumerate() {
                        let offset = n * CHUNK;
                        uploads
                            .lock()
                            .await
                            .append(
                                "qa",
                                &session,
                                &id,
                                offset,
                                chunk,
                                offset + chunk.len() == bytes.len(),
                                10 + index,
                            )
                            .unwrap();
                    }
                }
                let mut input = InferenceRequest::streaming(
                    &model,
                    vec![ChatMessage::text(ChatRole::User, "Inspect")],
                    vec![],
                );
                let refs = [Binding {
                    upload_id: id,
                    message_index: 0,
                    preview_rank: None,
                }];
                let _attachments = uploads
                    .lock()
                    .await
                    .attach("qa", &session, &target, &refs, &mut input, 10 + index)
                    .unwrap();
                samples.push(started.elapsed().as_micros());
                assert_eq!(
                    STANDARD.decode(&input.messages[0].images[0].data).unwrap(),
                    *bytes
                );
            }
            let mut store = uploads.lock().await;
            assert!(!store.has_session(&session));
            store.discard_session(&session);
            samples
        });
    }
    let mut cold = vec![];
    let mut warm = vec![];
    while let Some(result) = workers.join_next().await {
        let samples = result.unwrap();
        cold.push(samples[0]);
        warm.extend_from_slice(&samples[1..]);
    }
    assert_eq!((cold.len(), warm.len()), (4, 20));
    warm.sort_unstable();
    println!(
        "Upload + binding, 4 sessions, cold µs {cold:?}, warm p50 {} µs, p95 {} µs",
        warm[9], warm[18]
    );
}

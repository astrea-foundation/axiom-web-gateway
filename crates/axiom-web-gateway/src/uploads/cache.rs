//! Optional session image reuse. Every hit still goes through normal upload
//! admission and owns a fresh, single-use request binding. Only the encrypted
//! copy remains between requests. Cache pressure always yields to active work.
use super::{ACCOUNT_BYTES, Upload};
use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{AeadInPlace as _, KeyInit as _},
};
use sha2::{Digest as _, Sha256};
use std::{collections::VecDeque, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

const SESSION_BYTES: usize = 24 * 1024 * 1024;
const SESSION_ENTRIES: usize = 16;
const GLOBAL_BYTES: usize = 64 * 1024 * 1024;
const GLOBAL_ENTRIES: usize = 256;

struct Image {
    handle: String,
    account: String,
    session: String,
    model: String,
    mime: String,
    digest: String,
    expires: u64,
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 12],
    tag: Tag,
    ciphertext: Zeroizing<Vec<u8>>,
    _capacity: OwnedSemaphorePermit,
}

#[derive(Default)]
pub(super) struct Images(VecDeque<Image>);

impl Images {
    pub(super) fn prune(&mut self, now: u64) {
        self.0.retain(|image| image.expires > now);
    }
    pub(super) fn discard(&mut self, session: &str) {
        self.0.retain(|image| image.session != session);
    }
    pub(super) fn reserve_active(
        &mut self,
        account: &str,
        pending: usize,
        length: usize,
        capacity: &Semaphore,
    ) {
        while self.account_bytes(account) + pending + length > ACCOUNT_BYTES {
            let Some(index) = self.0.iter().position(|i| i.account == account) else {
                break;
            };
            self.0.remove(index);
        }
        while capacity.available_permits() < length && !self.0.is_empty() {
            self.0.pop_front();
        }
    }

    fn account_bytes(&self, account: &str) -> usize {
        self.0
            .iter()
            .filter(|i| i.account == account)
            .map(|i| i.ciphertext.len())
            .sum()
    }
    pub(super) fn restore(&self, handle: &str, upload: &mut Upload) -> bool {
        let Some(image) = self.0.iter().find(|i| {
            i.handle == handle
                && i.account == upload.account
                && i.session == upload.session
                && i.model == upload.request.model
                && i.mime == upload.request.mime_type
                && i.digest == upload.request.sha256
                && i.ciphertext.len() == upload.request.length
        }) else {
            return false;
        };
        let mut bytes = image.ciphertext.clone();
        let cipher = Aes256Gcm::new((&*image.key).into());
        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&image.nonce),
                handle.as_bytes(),
                &mut bytes,
                &image.tag,
            )
            .is_err()
            || hex::encode(Sha256::digest(&*bytes)) != upload.request.sha256
        {
            return false;
        }
        upload.bytes = bytes;
        upload.sealed = true;
        true
    }

    // Called once on consumption by chat. Neither partial/aborted uploads
    // nor image and video generation references populate the cache.
    pub(super) fn remember(
        &mut self,
        upload: &mut Upload,
        capacity: &Arc<Semaphore>,
        pending: usize,
    ) {
        let Some(handle) = upload.cache_on_attach.take() else {
            return;
        };
        let length = upload.bytes.len();
        if length > SESSION_BYTES
            || self.account_bytes(&upload.account) + pending + length > ACCOUNT_BYTES
        {
            return;
        }
        let mut session_bytes = 0;
        let mut session_count = 0;
        for image in self.0.iter().filter(|i| i.session == upload.session) {
            session_bytes += image.ciphertext.len();
            session_count += 1;
        }
        while session_count >= SESSION_ENTRIES || session_bytes + length > SESSION_BYTES {
            let Some(index) = self.0.iter().position(|i| i.session == upload.session) else {
                return;
            };
            let Some(evicted) = self.0.remove(index) else {
                return;
            };
            session_count -= 1;
            session_bytes -= evicted.ciphertext.len();
        }
        let mut total: usize = self.0.iter().map(|i| i.ciphertext.len()).sum();
        while self.0.len() >= GLOBAL_ENTRIES || total + length > GLOBAL_BYTES {
            let Some(evicted) = self.0.pop_front() else {
                return;
            };
            total -= evicted.ciphertext.len();
        }
        let Ok(size) = u32::try_from(length) else {
            return;
        };
        let Ok(permit) = Arc::clone(capacity).try_acquire_many_owned(size) else {
            return;
        };
        let key = Zeroizing::new(rand::random::<[u8; 32]>());
        let nonce = rand::random::<[u8; 12]>();
        let mut ciphertext = std::mem::take(&mut upload.bytes);
        let cipher = Aes256Gcm::new((&*key).into());
        let Ok(tag) = cipher.encrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            handle.as_bytes(),
            &mut ciphertext,
        ) else {
            return;
        };
        self.0.push_back(Image {
            handle,
            account: upload.account.clone(),
            session: upload.session.clone(),
            model: upload.request.model.clone(),
            mime: upload.request.mime_type.clone(),
            digest: upload.request.sha256.clone(),
            expires: upload.expires,
            key,
            nonce,
            tag,
            ciphertext,
            _capacity: permit,
        });
    }
}

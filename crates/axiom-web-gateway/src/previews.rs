//! Web-only policy for optional historical images. The shared provider adapter
//! owns the canonical vision representation and encrypted-size calculation.
use crate::uploads::Preview;
use anyhow::{Result, ensure};
use axiom_web_gateway_core::{
    inference::{ChatRole, ImageContent, InferenceRequest, ModelInfo},
    secure_client::{NEAR_REQUEST_BUDGET_BYTES, near_request_bytes, vision_image},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::{
    ExtendedColorType, ImageEncoder as _, ImageFormat,
    codecs::png::{CompressionType, FilterType, PngEncoder},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

// At most sixteen images can be bound by the browser. Never keep reducing a
// preview until it is unreadable. Stop at half size or 384², whichever is larger.
const SCALES: [u32; 3] = [7, 6, 4];
const MIN_AREA: u64 = 384 * 384;

fn smaller(source: &ImageContent, eighths: u32) -> Result<Option<ImageContent>> {
    // Input has already passed the shared client's WebP and pixel bounds.
    ensure!(source.mime_type == "image/webp", "invalid prepared format");
    let bytes = Zeroizing::new(STANDARD.decode(&source.data)?);
    let raster = image::load_from_memory_with_format(&bytes, ImageFormat::WebP)?;
    let width = (raster.width() * eighths / 8).max(1);
    let height = (raster.height() * eighths / 8).max(1);
    if u64::from(width) * u64::from(height) < MIN_AREA {
        return Ok(None);
    }
    let scaled = raster
        .resize_exact(width, height, image::imageops::FilterType::Triangle)
        .into_rgba8();
    // A lossless handoff keeps WebP preparation and its quality settings in
    // one place. Every tier is derived from the same original prepared copy.
    let mut png = Zeroizing::new(Vec::new());
    PngEncoder::new_with_quality(&mut *png, CompressionType::Fast, FilterType::NoFilter)
        .write_image(&scaled, width, height, ExtendedColorType::Rgba8)?;
    Ok(Some(vision_image(&ImageContent {
        mime_type: "image/png".into(),
        data: STANDARD.encode(&*png),
    })?))
}

pub(super) async fn fit_history(
    model: &ModelInfo,
    mut request: InferenceRequest,
    previews: &[Preview],
    cancellation: &CancellationToken,
) -> Result<InferenceRequest> {
    if previews.is_empty() || previews.len() > 16 {
        return Ok(request);
    }
    let latest = request
        .messages
        .iter()
        .rposition(|m| m.role == ChatRole::User)
        .unwrap_or(0);
    let mut sources: Vec<_> = previews
        .iter()
        .filter(|p| p.message < latest)
        .map(|p| (*p, request.messages[p.message].images[p.image].clone()))
        .collect();
    sources.sort_by_key(|(p, _)| std::cmp::Reverse(p.rank));
    let model = model.clone();
    let cancelled = cancellation.child_token();
    let _stop = cancelled.clone().drop_guard();
    let work = tokio::task::spawn_blocking(move || -> Result<_> {
        for scale in SCALES {
            for (p, source) in &sources {
                ensure!(!cancelled.is_cancelled(), "preview preparation cancelled");
                // A discretionary preview must never turn a recoverable size
                // error into a decoder failure. Retain the best usable copy.
                let Ok(Some(candidate)) = smaller(source, scale) else {
                    continue;
                };
                let previous = &mut request.messages[p.message].images[p.image];
                if candidate.data.len() >= previous.data.len() {
                    continue;
                }
                *previous = candidate;
                if near_request_bytes(&model, &request)? <= NEAR_REQUEST_BUDGET_BYTES {
                    return Ok(request);
                }
            }
        }
        Ok(request)
    });
    tokio::select! {
        biased;
        () = cancellation.cancelled() => anyhow::bail!("preview preparation cancelled"),
        result = work => result?,
    }
}

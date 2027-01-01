#[cfg(feature = "rsb")]
use crate::{PatchCreateOptions, md5_hash};
use crate::{Result, vcdiff, verify_hash};

#[cfg(feature = "rsb")]
pub(crate) fn create(
    source: &[u8],
    target: &[u8],
    options: PatchCreateOptions,
) -> Result<([u8; 16], Option<Vec<u8>>)> {
    let delta = (source != target)
        .then(|| options.encode_delta(source, target))
        .transpose()?;
    Ok((md5_hash(source), delta))
}

pub(crate) fn apply(
    context: impl Into<String>,
    source: &[u8],
    source_md5: [u8; 16],
    delta: Option<&[u8]>,
    options: vcdiff::DecodeOptions,
) -> Result<Vec<u8>> {
    verify_hash(context, source, source_md5)?;
    decode(source, delta, options)
}

pub(crate) fn decode(
    source: &[u8],
    delta: Option<&[u8]>,
    options: vcdiff::DecodeOptions,
) -> Result<Vec<u8>> {
    match delta {
        Some(delta) => vcdiff::decode_with_options(source, delta, options),
        None => Ok(source.to_vec()),
    }
}

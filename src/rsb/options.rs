use crate::{PatchError, PatchHeaderLayout, Result, vcdiff};

const CLIENT_BASE_LIMIT: usize = 64 * 1024 * 1024;

/// The byte sequence used as the VCDIFF dictionary and target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketDeltaBasis {
    /// The RSG as stored in the bundle, including padding.
    Stored,
    /// Twinning expands and aligns both partitions.
    TwinningRaw,
    /// China iOS expands only applicable texture data.
    ChinaTexture,
}

/// Packet representation and write policy. International validation can be
/// adjusted separately without changing the patch format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum PatchProfile {
    #[default]
    International,
    China,
    TwinningRaw,
}

impl PatchProfile {
    pub const fn header_layout(self) -> PatchHeaderLayout {
        match self {
            Self::China => PatchHeaderLayout::Aligned56,
            _ => PatchHeaderLayout::Packed48,
        }
    }

    pub const fn packet_delta_basis(self) -> PacketDeltaBasis {
        match self {
            Self::International => PacketDeltaBasis::Stored,
            Self::TwinningRaw => PacketDeltaBasis::TwinningRaw,
            Self::China => PacketDeltaBasis::ChinaTexture,
        }
    }

    pub(super) const fn uses_client_limits(self, strict: bool) -> bool {
        match self {
            Self::International => strict,
            Self::China => true,
            Self::TwinningRaw => false,
        }
    }

    /// Maximum decoded bytes for one complete VCDIFF file, across all windows.
    /// Use the actual dictionary length, which may include expanded textures.
    pub fn delta_output_limit(self, strict: bool, source_len: usize, delta_len: usize) -> usize {
        if !self.uses_client_limits(strict) {
            i32::MAX as usize
        } else if source_len <= CLIENT_BASE_LIMIT {
            CLIENT_BASE_LIMIT
        } else if self == Self::China {
            source_len
        } else {
            // The international iOS client multiplies in f64, then truncates.
            (source_len.saturating_add(delta_len) as f64 * 1.001) as usize
        }
    }

    pub(super) fn validate_name(self, name: &str, strict: bool) -> Result<()> {
        if self.uses_client_limits(strict) && name.chars().count() >= 128 {
            return Err(PatchError::MissingNameTerminator { name: name.into() });
        }
        Ok(())
    }
}

/// Options for creating a complete RSB v4 patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchCreateOptions {
    pub profile: PatchProfile,
    /// Require international iOS name, padding and delta limits (default true).
    /// Other profiles keep their own rules regardless of this switch.
    pub strict: bool,
    pub vcdiff: vcdiff::EncodeOptions,
}

impl Default for PatchCreateOptions {
    fn default() -> Self {
        Self::new(PatchProfile::default())
    }
}

impl PatchCreateOptions {
    pub const fn new(profile: PatchProfile) -> Self {
        Self {
            profile,
            strict: true,
            vcdiff: vcdiff::EncodeOptions::interleaved(),
        }
    }

    pub(crate) fn encode_delta(self, source: &[u8], target: &[u8]) -> Result<Vec<u8>> {
        let limit = self
            .profile
            .delta_output_limit(self.strict, source.len(), 0);
        // With large international dictionaries the final size of the
        // encoded delta participates in the limit. Other limits are known now.
        if target.len() > limit
            && !(self.strict
                && self.profile == PatchProfile::International
                && source.len() > CLIENT_BASE_LIMIT)
        {
            return Err(PatchError::OutputLimitExceeded { limit });
        }
        let delta = vcdiff::encode_with_options(source, target, self.vcdiff)?;
        let limit = self
            .profile
            .delta_output_limit(self.strict, source.len(), delta.len());
        if target.len() > limit {
            return Err(PatchError::OutputLimitExceeded { limit });
        }
        Ok(delta)
    }
}

/// The archive budget is separate from the per-delta and container limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchApplyOptions {
    /// None detects the profile using the layout and source packet hashes.
    pub profile: Option<PatchProfile>,
    /// Applies only to International, including when detected automatically.
    /// Source hashes, archive structure and explicit budgets are always checked.
    pub strict: bool,
    pub vcdiff: vcdiff::DecodeOptions,
    pub max_archive_size: usize,
}

impl PatchApplyOptions {
    /// Explicit selection also handles patches with indistinguishable dictionaries.
    pub const fn new(profile: PatchProfile) -> Self {
        Self {
            profile: Some(profile),
            ..Self::automatic()
        }
    }

    pub const fn automatic() -> Self {
        Self {
            profile: None,
            strict: true,
            vcdiff: vcdiff::DecodeOptions::new(i32::MAX as usize),
            max_archive_size: isize::MAX as usize,
        }
    }

    pub(super) fn decode_options(
        self,
        profile: PatchProfile,
        source_len: usize,
        delta_len: usize,
    ) -> vcdiff::DecodeOptions {
        let client = profile.delta_output_limit(self.strict, source_len, delta_len);
        vcdiff::DecodeOptions::new(self.vcdiff.max_output_size.min(client))
    }

    pub(super) fn check_archive_size(self, size: u64) -> Result<usize> {
        if size > self.max_archive_size as u64 || size > isize::MAX as u64 {
            return Err(PatchError::ArchiveLimitExceeded {
                actual: size,
                limit: self.max_archive_size.min(isize::MAX as usize),
            });
        }
        Ok(size as usize)
    }
}

impl Default for PatchApplyOptions {
    fn default() -> Self {
        Self::automatic()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_new_packet_is_rejected_before_encoding() {
        let target = vec![0; CLIENT_BASE_LIMIT + 1];
        for profile in [PatchProfile::International, PatchProfile::China] {
            let options = PatchCreateOptions::new(profile);
            assert!(matches!(
                options.encode_delta(&[], &target),
                Err(PatchError::OutputLimitExceeded {
                    limit: CLIENT_BASE_LIMIT
                })
            ));
        }
    }
}

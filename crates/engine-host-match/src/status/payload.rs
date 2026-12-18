//! OAuth Token Status List §§4, 5.1 and 8.3, after JWS verification.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use miniz_oxide::inflate::stream::{inflate, InflateState};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};
use siros_openid4vp::host::{Seconds, Timestamp};
use siros_openid4vp::jose::{NumericDate, Skew, Validity};
use siros_openid4vp::json::Node;

pub(super) struct Payload {
    issued_at: u64,
    expires_at: Option<u64>,
    bits: Width,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Width {
    One = 1,
    Two = 2,
    Four = 4,
    Eight = 8,
}

impl Payload {
    pub(super) fn read(json: &str, issuer: &str, uri: &str, now: u64) -> Option<Self> {
        let claims = Node::parse(json).ok()?;
        let claims = claims.as_object()?;
        if claims.get("sub")?.as_str()? != uri
            || claims
                .get("iss")
                .is_some_and(|v| v.as_str() != Some(issuer))
            || claims.get("aud").is_some()
        {
            return None;
        }
        let now = Timestamp(now);
        let skew = Skew::new(Seconds(0)).ok()?;
        let validity = Validity::of(claims).ok()?;
        validity.check(now, skew).ok()?;
        let iat = claims.get("iat")?;
        Validity::read(None, Some(iat))
            .ok()?
            .check(now, skew)
            .ok()?;
        let issued_at = u64::try_from(NumericDate::of(iat)?.seconds()).ok()?;
        let mut expires_at = validity
            .exp()
            .and_then(|exp| u64::try_from(exp.seconds()).ok());
        if let Some(ttl) = claims.get("ttl") {
            let Node::Number(seconds) = ttl else {
                return None;
            };
            let seconds = seconds.to_double()?;
            if !seconds.is_finite() || seconds <= 0.0 {
                return None;
            }
            // §8.3 measures the refresh interval from resolution, not issuance.
            let refresh = now.0.saturating_add(seconds.ceil() as u64);
            expires_at = Some(expires_at.map_or(refresh, |exp| exp.min(refresh)));
        }

        let list = claims.get("status_list")?;
        let Node::Number(bits) = list.get("bits")? else {
            return None;
        };
        let bits = match bits.as_u64()? {
            1 => Width::One,
            2 => Width::Two,
            4 => Width::Four,
            8 => Width::Eight,
            _ => return None,
        };
        let compressed = URL_SAFE_NO_PAD.decode(list.get("lst")?.as_str()?).ok()?;
        let bytes = unpack(&compressed)?;
        Some(Self {
            issued_at,
            expires_at,
            bits,
            bytes,
        })
    }

    pub(super) fn at(&self, index: u64) -> Option<u8> {
        // Entries run from the least significant bits of each byte upward.
        let bits = self.bits as u64;
        let offset = index.checked_mul(bits)?;
        let byte = self.bytes.get(usize::try_from(offset / 8).ok()?)?;
        let shift = offset % 8;
        Some((byte >> shift) & (u8::MAX >> (8 - bits)))
    }

    pub(super) fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    pub(super) fn issued_at(&self) -> u64 {
        self.issued_at
    }
}

/// Accept one complete zlib stream, including its checksum and no suffix.
fn unpack(mut input: &[u8]) -> Option<Vec<u8>> {
    const LIMIT: usize = 8 << 20;
    let mut state = InflateState::new_boxed(DataFormat::Zlib);
    let mut bytes = Vec::new();
    let mut block = [0; 16 * 1024];
    loop {
        let part = inflate(&mut state, input, &mut block, MZFlush::None);
        if part.bytes_written > LIMIT - bytes.len() {
            return None;
        }
        bytes.extend_from_slice(block.get(..part.bytes_written)?);
        input = input.get(part.bytes_consumed..)?;
        match part.status.ok()? {
            MZStatus::StreamEnd => return (input.is_empty() && !bytes.is_empty()).then_some(bytes),
            MZStatus::Ok if part.bytes_written != 0 || part.bytes_consumed != 0 => {}
            _ => return None,
        }
    }
}

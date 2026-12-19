//! The web wallet distribution. Native backends provide their own readers.
//! Only the browser package decides which compressed files to embed.

use siros_zkp_catalogues::{providers::Provider, rulebook::NymAuthRulebook, system::NymAuthSystem};

pub(crate) fn plugins() -> impl Iterator<Item = Provider<NymAuthRulebook>> {
    let mut plugins: Vec<_> = siros_zkp_backend_longfellow::providers()
        .chain(siros_zkp_backend_vega::providers())
        .collect();
    plugins.sort_by_key(|p| NymAuthSystem::ALL.iter().position(|s| *s == p.system));
    plugins.into_iter()
}

#[cfg(feature = "bundled")]
pub(crate) fn archive(system: NymAuthSystem) -> Option<&'static [u8]> {
    macro_rules! file {
        ($name:literal) => {
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../artifacts/", $name))
        };
    }
    use NymAuthSystem::*;
    Some(match system {
        LongfellowV1 => file!("longfellow/circuits.zst"),
        VegaV1 => file!("vega/shapes.zst"),
        LongfellowV07 => file!("longfellow-v07/nym_auth_mdoc_v07.lfa2.zst"),
        LongfellowV07Item => file!("longfellow-v07-item/nym_auth_mdoc_v07_item.lfa2.zst"),
        #[cfg(feature = "v2")]
        LongfellowV2 => file!("longfellow-v2/nym_auth_mdoc_v07.lfa2.zst"),
        #[cfg(feature = "v2")]
        LongfellowV2Item => file!("longfellow-v2-item/nym_auth_mdoc_v07_item.lfa2.zst"),
        #[cfg(feature = "v2")]
        LongfellowV2Age => file!("longfellow-v2-age/nym_auth_mdoc_v07_age.lfa2.zst"),
        #[cfg(feature = "v2")]
        LongfellowV2ItemAge => file!("longfellow-v2-item-age/nym_auth_mdoc_v07_item_age.lfa2.zst"),
        #[cfg(not(feature = "v2"))]
        _ => return None,
    })
}

#[cfg(not(feature = "bundled"))]
pub(crate) fn archive(_: NymAuthSystem) -> Option<&'static [u8]> {
    None
}

#!/usr/bin/env bash
# Downloads the circuit artifacts the system rulebooks pin (Section 8) from their reference copies,
# and checks them against the pins.
#
#   proving/scripts/fetch-artifacts.sh
#   # writes proving/artifacts/{longfellow,vega,longfellow-v07,longfellow-v07-item}/
set -eu
cd "$(dirname "$0")/.."
readdit=https://raw.githubusercontent.com/AltmannPeter/readdit-demo
fetch() {
    local system="$1"
    local name="$2"
    local url="$3"
    local pin="$4"
    mkdir -p "artifacts/$system"
    curl --proto '=https' -fsSL -o "artifacts/$system/$name" "$url"
    echo "$pin  artifacts/$system/$name" | sha256sum -c -
}
# The catalogue serves the two v1 archives under their rulebook hashes.
catalogue=https://api.circuits.siros.org/v1/artifacts/sha256
longfellow=6c4b96ed431ee547a3a2e5b62621943a9a0a44646267653bf2db0fcc269b5c3b
vega=b457ba5382eb7604ef035e790f2cb24f0cd5fdcd065f383ff1c2c49fab1bb4df
fetch longfellow circuits.zst "$catalogue/$longfellow" "$longfellow"
fetch vega shapes.zst "$catalogue/$vega" "$vega"
# systems/longfellow-nym_auth-0.7.md, Sections 8 and 10: readdit-demo ee003eeb.
v07=$readdit/ee003eebbf9b49e475a697290cbd9798bf250dc7/native/longfellow/nym-auth-zk-v07
fetch longfellow-v07 nym_auth_mdoc_v07.lfa2.zst "$v07/circuits/nym_auth_mdoc_v07.lfa2.zst" \
    218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd
# systems/longfellow-nym_auth-0.7-item.md, Section 8: the rulebook holds the artifact, at the
# commit of its pull request #12 on the fork's branch zkp-req-split. The source moves to
# sirosfoundation/nym_auth_rulebook when #12 merges.
item=https://raw.githubusercontent.com/Wicpar/nym_auth_rulebook/f65ebd82e88d484c6f24eff7fdb88b3aa61c26cf
fetch longfellow-v07-item nym_auth_mdoc_v07_item.lfa2.zst \
    "$item/artifacts/nym_auth_mdoc_v07_item.lfa2.zst" \
    8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173

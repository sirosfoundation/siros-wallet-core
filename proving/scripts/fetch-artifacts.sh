#!/usr/bin/env bash
# Downloads the circuit artifacts the system rulebooks pin (Section 8) from their reference copies
# in readdit-demo at the commit of Section 10, and checks them against the pins.
#
#   proving/scripts/fetch-artifacts.sh    # writes proving/artifacts/{longfellow,vega,longfellow-v07}/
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
# The v1 systems' rulebooks name readdit-demo 1cf3f26.
v1=$readdit/1cf3f2610318e896b0a1cde4b30d6b15d94ccfd0/native
fetch longfellow circuits.zst "$v1/longfellow/circuits/mdoc/circuits.zst" \
    6c4b96ed431ee547a3a2e5b62621943a9a0a44646267653bf2db0fcc269b5c3b
fetch vega shapes.zst "$v1/vega/circuits/mdoc/shapes.zst" \
    b457ba5382eb7604ef035e790f2cb24f0cd5fdcd065f383ff1c2c49fab1bb4df
# systems/longfellow-nym_auth-0.7.md, Sections 8 and 10: readdit-demo ee003eeb.
v07=$readdit/ee003eebbf9b49e475a697290cbd9798bf250dc7/native/longfellow/nym-auth-zk-v07
fetch longfellow-v07 nym_auth_mdoc_v07.lfa2.zst "$v07/circuits/nym_auth_mdoc_v07.lfa2.zst" \
    218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd

#!/usr/bin/env bash
# Only the private, ordinary hosted Ubuntu 26.04 CI runner. Upgrade the
# actual mapped Node glibc source family, not the user's host/daily Docker.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == WangJinyangX/CareContinuo && "${RUNNER_OS:-}" == Linux ]]
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 26.04 ]]
out="${RUNNER_TEMP:?}/care-host-apt-repair"
mkdir "$out"
sources=/etc/apt/sources.list.d/ubuntu.sources
[[ -f "$sources" && ! -L "$sources" ]]
# Use only the runner's Ubuntu distribution source, with its installed official
# archive trust anchor; never bypass APT signature checks or use other repos.
grep -F 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' "$sources"
grep -E '^Suites:.*(^|[[:space:]])resolute-security([[:space:]]|$)' "$sources"
while IFS= read -r line; do
    for uri in ${line#URIs:}; do
        [[ "$uri" =~ ^https?://([a-zA-Z0-9.-]+\.)?(archive\.ubuntu\.com|security\.ubuntu\.com)/ubuntu/?$ ]]
    done
done < <(grep '^URIs:' "$sources")
[[ -f /usr/share/keyrings/ubuntu-archive-keyring.gpg ]]
cp "$sources" "$out/ubuntu.sources"
opts=(-o "Dir::Etc::sourcelist=$sources" -o 'Dir::Etc::sourceparts=-' -o 'Acquire::AllowInsecureRepositories=false' -o 'APT::Get::AllowUnauthenticated=false')
dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' libc6 libc-bin > "$out/before.tsv"
sudo apt-get "${opts[@]}" update > "$out/update.log" 2>&1
apt-cache "${opts[@]}" policy libc6 libc-bin > "$out/policy.txt"
libc_candidate=$(apt-cache "${opts[@]}" policy libc6 | awk '/Candidate:/{print $2;exit}')
bin_candidate=$(apt-cache "${opts[@]}" policy libc-bin | awk '/Candidate:/{print $2;exit}')
[[ -n "$libc_candidate" && "$libc_candidate" == "$bin_candidate" && "$libc_candidate" != '(none)' ]]
# Ubuntu official USN-9923-1 and its three exact CVE records publish this
# first fixed version. The two other glibc and five gcc source records in
# the original runner remain separately checked; no exception is implied.
dpkg --compare-versions "$libc_candidate" ge 2.43-2ubuntu2.9
installed=$(dpkg-query -W -f='${Version}' libc6)
dpkg --compare-versions "$libc_candidate" ge "$installed"
aptget=(apt-get "${opts[@]}" --no-install-recommends --only-upgrade --no-remove install "libc6=$libc_candidate" "libc-bin=$libc_candidate")
sudo "${aptget[0]}" -s "${aptget[@]:1}" > "$out/simulation.txt" 2>&1
! grep -Eq '^Remv ' "$out/simulation.txt"
# The simulation may require another already-installed glibc binary of the
# same supported source version. Refuse unrelated upgrades or introductions.
while read -r pkg; do
    [[ -n "$pkg" ]]
    dpkg-query -W -f='${db:Status-Status}' "$pkg" | grep -Fx installed
    apt-cache "${opts[@]}" show "$pkg=$libc_candidate" | grep -E '^Source: glibc( |$)'
done < <(awk '/^Inst /{print $2}' "$out/simulation.txt")
sudo DEBIAN_FRONTEND=noninteractive "${aptget[0]}" -y "${aptget[@]:1}" > "$out/install.log" 2>&1
dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' libc6 libc-bin > "$out/after.tsv"
[[ "$(dpkg-query -W -f='${Version}' libc6)" == "$libc_candidate" ]]
[[ "$(dpkg-query -W -f='${Version}' libc-bin)" == "$libc_candidate" ]]
printf 'Verified signed APT glibc update to %s; remaining actual-source advisory gate still applies\n' "$libc_candidate"

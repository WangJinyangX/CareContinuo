#!/usr/bin/env bash
# Only the private, ordinary hosted Ubuntu 26.04 CI runner. Upgrade the
# actual mapped Node glibc source family, not the user's host/daily Docker.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == WangJinyangX/CareContinuo && "${RUNNER_OS:-}" == Linux && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]]
[[ "${GITHUB_JOB:-}" == verify || "${GITHUB_JOB:-}" == preproduction ]]
out="${RUNNER_TEMP:?}/care-host-apt-repair"
mkdir "$out"
step=host_identity
finish() {
    rc=$?
    trap - EXIT
    printf '{"source":"%s","run":"%s","attempt":"%s","job":"%s","step":"%s","exit":%d}\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$GITHUB_JOB" "$step" "$rc" > "$out/status.json"
    if ((rc != 0)); then printf 'Host package maintenance did not pass at %s (exit %d); preserve available originals\n' "$step" "$rc"; fi
    exit "$rc"
}
trap finish EXIT
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 26.04 ]]
step=original_sources
sources=/etc/apt/sources.list.d/ubuntu.sources
mirrors=/etc/apt/apt-mirrors.txt
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
[[ -f "$sources" && ! -L "$sources" && "$(stat -c '%u' "$sources")" == 0 ]]
cp "$sources" "$out/ubuntu.sources"
if [[ -e "$mirrors" || -L "$mirrors" ]]; then
    [[ -f "$mirrors" && ! -L "$mirrors" && "$(stat -c '%u' "$mirrors")" == 0 ]]
    cp "$mirrors" "$out/apt-mirrors.txt"
fi
[[ -f "$keyring" && ! -L "$keyring" && "$(stat -c '%u' "$keyring")" == 0 ]]
sha256sum "$keyring" | awk '{print $1}' > "$out/archive-keyring.sha256"
step=source_validation
python3 -B deploy/preprod/host_apt_sources.py "$out"
# Use the validated, private equivalent only, preserving the runner-wide apt sources.
opts=(-o "Dir::Etc::sourcelist=$out/selected.sources" -o 'Dir::Etc::sourceparts=-' -o 'Acquire::AllowInsecureRepositories=false' -o 'APT::Get::AllowUnauthenticated=false')
step=installed_before
dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' libc6 libc-bin > "$out/before.tsv"
step=official_apt_update
sudo apt-get "${opts[@]}" update > "$out/update.log" 2>&1
step=official_candidate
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
step=simulation
sudo "${aptget[0]}" -s "${aptget[@]:1}" > "$out/simulation.txt" 2>&1
! grep -Eq '^Remv ' "$out/simulation.txt"
# The simulation may require another already-installed glibc binary of the
# same supported source version. Refuse unrelated upgrades or introductions.
while read -r pkg; do
    [[ -n "$pkg" ]]
    dpkg-query -W -f='${db:Status-Status}' "$pkg" | grep -Fx installed
    installed_pkg=$(dpkg-query -W -f='${Version}' "$pkg")
    dpkg --compare-versions "$libc_candidate" ge "$installed_pkg"
    apt-cache "${opts[@]}" show "$pkg=$libc_candidate" | grep -E '^Source: glibc( |$)'
done < <(awk '/^Inst /{print $2}' "$out/simulation.txt")
step=install
sudo DEBIAN_FRONTEND=noninteractive "${aptget[0]}" -y "${aptget[@]:1}" > "$out/install.log" 2>&1
step=installed_after
dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' libc6 libc-bin > "$out/after.tsv"
[[ "$(dpkg-query -W -f='${Version}' libc6)" == "$libc_candidate" ]]
[[ "$(dpkg-query -W -f='${Version}' libc-bin)" == "$libc_candidate" ]]
step=complete
printf 'Verified signed APT glibc update to %s; remaining actual-source advisory gate still applies\n' "$libc_candidate"

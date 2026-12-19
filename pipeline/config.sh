# Addresses used to label the flows. The defaults match the published (anonymized) pcaps.
# To run on the original captures, put the original addresses in config.local.sh.
export ATTACKER_IP=10.0.212.66
export BOT_PREFIX=10.0.212.
export BOT_NEW_PREFIX=10.0.212.
export TESTBED_PREFIX=10.0.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$HERE/config.local.sh" ] && source "$HERE/config.local.sh"

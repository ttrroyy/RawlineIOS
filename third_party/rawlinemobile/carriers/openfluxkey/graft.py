"""Brings the carriers of the fork's current version into its last version that still had the Yandex, Boards and MAX ones.

The fork dropped those carriers when it added DION, Kontur.Talk and OK, but the exits running them are still there.
The carriers both versions have kept their wire format, so one client serves the exits of both.
Usage: graft.py <checkout of openflux-server>"""
import subprocess
import sys
import time

REPOSITORY = 'https://github.com/wlruscfd/openflux-server.git'
REVISION = '074904dd756e4968072de63b3d3161f112226cca'
PATHS = ['transport/dion', 'transport/ktalk', 'transport/ktalktls', 'transport/okrelay', 'transport/okturn', 'transport/internal/rtcnet',
         'transport/mts', 'transport/cupsonline', 'transport/striped.go', 'transport/codec.go', 'transport/yandex/telemost.go',
         'transport/yandex/telemost_lane.go', 'transport/yandex/telemost_net.go', 'transport/yandex/telemost_stripe.go', 'transport/yandex/backoff.go']


def git(*args, check=True):
    return subprocess.run(['git', '-C', sys.argv[1], *args], check=check).returncode == 0


for attempt in range(4):
    time.sleep(15 * attempt)
    if git('fetch', '-q', '--depth=1', REPOSITORY, REVISION, check=False):
        break
else:
    sys.exit('graft: could not fetch ' + REVISION)
if subprocess.check_output(['git', '-C', sys.argv[1], 'rev-parse', 'FETCH_HEAD'], text=True).strip() != REVISION:
    sys.exit('graft: another revision came')
git('checkout', '-q', REVISION, '--', *PATHS)

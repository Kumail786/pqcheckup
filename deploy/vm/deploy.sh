#!/usr/bin/env bash
# Ship the current commit to the server and (re)start it. Run on your own computer:
#   deploy/vm/deploy.sh ubuntu@<server-ip> [path-to-ssh-key]
# Only committed code is shipped (git archive HEAD); the server needs no GitHub access.
# The settings file /srv/pqcheckup/pqcheckup.env on the server is never touched.
set -euo pipefail
target=${1:?usage: deploy/vm/deploy.sh user@host [ssh-key]}
key=${2:-$HOME/.ssh/pqcheckup_server}
ssh_cmd=(ssh -i "$key" -o IdentitiesOnly=yes "$target")

cd "$(git rev-parse --show-toplevel)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "note: uncommitted changes are not deployed; only commit $(git rev-parse --short HEAD) is."
fi
rev=$(git rev-parse --short HEAD)

echo "== uploading $rev"
git archive --format=tar HEAD | "${ssh_cmd[@]}" "set -e
    test -f /srv/pqcheckup/pqcheckup.env || { echo 'missing /srv/pqcheckup/pqcheckup.env'; exit 1; }
    rm -rf /srv/pqcheckup/app.new && mkdir -p /srv/pqcheckup/app.new
    tar -x -C /srv/pqcheckup/app.new
    echo $rev > /srv/pqcheckup/app.new/REVISION
    rm -rf /srv/pqcheckup/app.old
    if [ -d /srv/pqcheckup/app ]; then mv /srv/pqcheckup/app /srv/pqcheckup/app.old; fi
    mv /srv/pqcheckup/app.new /srv/pqcheckup/app"

echo "== building and starting"
"${ssh_cmd[@]}" "set -e
    cd /srv/pqcheckup/app
    docker compose --env-file /srv/pqcheckup/pqcheckup.env -f deploy/vm/compose.yaml \
        up -d --build --remove-orphans --wait --wait-timeout 180
    docker image prune -f >/dev/null
    docker compose --env-file /srv/pqcheckup/pqcheckup.env -f deploy/vm/compose.yaml ps"

url=$("${ssh_cmd[@]}" "grep -E '^PQCHECKUP_PUBLIC_URL=' /srv/pqcheckup/pqcheckup.env | cut -d= -f2-")
echo "== checking $url/healthz"
curl --fail --silent --show-error --retry 30 --retry-all-errors --retry-delay 2 "$url/healthz"
echo
echo "Deployed $rev to $url"

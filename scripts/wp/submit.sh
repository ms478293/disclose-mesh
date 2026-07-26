#!/usr/bin/env bash
# Saviourr DISCLOSE-MESH — wp.org SVN submission helper.
#
# Run this AFTER wp.org plugin review approval. Until then, only the
# initial-submission zip should be uploaded at:
#   https://wordpress.org/plugins/developers/add/
#
# Once approved, wp.org grants you SVN write access at:
#   https://plugins.svn.wordpress.org/saviourr-disclose-mesh/
#
# Usage:
#   scripts/wp/submit.sh prepare        # check out SVN tree to /tmp/saviourr-disclose-mesh-svn
#   scripts/wp/submit.sh stage 1.0.0    # copy plugin files into trunk + tags/<v>
#   scripts/wp/submit.sh commit 1.0.0   # svn add/ci with WP_USER from env
#
# Required env: WP_USER (your wp.org username)
set -euo pipefail

SLUG="saviourr-disclose-mesh"
SVN_URL="https://plugins.svn.wordpress.org/$SLUG"
SVN_DIR="/tmp/${SLUG}-svn"
SRC_DIR="/tmp/wp-build/${SLUG}"
DIST_ZIP="/Users/mkt/disclose-mesh/dist/wp-plugin/${SLUG}-1.0.0.zip"

cmd="${1:-}"; ver="${2:-}"

case "$cmd" in
  prepare)
    if [[ -d "$SVN_DIR" ]]; then
      echo "[wp] svn tree exists; svn up..."
      (cd "$SVN_DIR" && svn up)
    else
      echo "[wp] checking out $SVN_URL ..."
      svn co "$SVN_URL" "$SVN_DIR"
    fi
    ;;
  stage)
    [[ -z "$ver" ]] && { echo "stage <version>"; exit 1; }
    [[ -d "$SVN_DIR" ]] || { echo "run prepare first"; exit 1; }
    # rebuild source tree from zip if missing
    if [[ ! -d "$SRC_DIR" ]]; then
      mkdir -p /tmp/wp-build && (cd /tmp/wp-build && unzip -o "$DIST_ZIP")
    fi
    rm -rf "$SVN_DIR/trunk"/* "$SVN_DIR/trunk"/.[!.]* 2>/dev/null || true
    mkdir -p "$SVN_DIR/trunk" "$SVN_DIR/tags/$ver" "$SVN_DIR/assets"
    cp -R "$SRC_DIR"/* "$SVN_DIR/trunk/"
    cp -R "$SRC_DIR"/* "$SVN_DIR/tags/$ver/"
    # wp.org pulls banner/icon from /assets/ at the SVN root, NOT from trunk/assets
    cp -R "$SRC_DIR/assets/"* "$SVN_DIR/assets/"
    rm -rf "$SVN_DIR/trunk/assets" "$SVN_DIR/tags/$ver/assets"
    echo "[wp] staged trunk + tags/$ver + /assets"
    ;;
  commit)
    [[ -z "$ver" ]] && { echo "commit <version>"; exit 1; }
    [[ -n "${WP_USER:-}" ]] || { echo "set WP_USER env"; exit 1; }
    cd "$SVN_DIR"
    svn add --force trunk tags assets 2>/dev/null || true
    svn status
    svn ci -m "Release $ver" --username "$WP_USER"
    ;;
  *)
    cat <<EOF
Saviourr DISCLOSE-MESH — wp.org submission

  $0 prepare           # svn checkout
  $0 stage 1.0.0       # copy plugin into trunk + tags/1.0.0 + /assets
  $0 commit 1.0.0      # svn ci as \$WP_USER

Initial submission (one-time, before SVN access exists):
  upload  $DIST_ZIP
  to      https://wordpress.org/plugins/developers/add/
  wait    for review (5–14 days), then run prepare/stage/commit.
EOF
    ;;
esac

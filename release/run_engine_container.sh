#!/usr/bin/env bash

exec docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 2g --cpus 2 \
  --tmpfs /tmp:rw,nosuid,nodev,exec,size=512m,mode=1777 \
  --tmpfs /pytmp:rw,nosuid,nodev,exec,size=2g,mode=1777 "$@"

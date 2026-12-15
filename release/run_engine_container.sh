#!/usr/bin/env bash

# The image's default account is for the Core loopback SSH daemon.
# Use the product gateway's identity for the other roles.
user=()
previous=
for arg; do
  # both spellings of the option: --role helper and --role=helper
  role=
  if [[ "$previous" == --role ]]; then
    role=$arg
  elif [[ "$arg" == --role=* ]]; then
    role=${arg#--role=}
  fi
  if [[ -n "$role" ]]; then
    [[ "$role" == core ]] || user=(--user 51000:51000)
    break
  fi
  previous=$arg
done

exec docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 2g --cpus 2 "${user[@]}" \
  --tmpfs /tmp:rw,nosuid,nodev,exec,size=512m,mode=1777 \
  --tmpfs /pytmp:rw,nosuid,nodev,exec,size=2g,mode=1777 "$@"

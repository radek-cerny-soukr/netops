#!/usr/bin/env bash

export LC_ALL=C
arch=$(uname -m || true)
cores=$(nproc || true)
cpu_info=$(lscpu 2>/dev/null || true)
model=$(awk -F ': *' '$1 == "Model name" { print $2; exit }' <<< "$cpu_info" || true)
if [[ -z "$model" && -r /proc/cpuinfo ]]; then
  model=$(awk -F ': *' '$1 ~ /^(model name|Hardware)[[:space:]]*$/ { print $2; exit }' /proc/cpuinfo || true)
fi
mhz=$(awk -F ': *' '$1 == "CPU MHz" { print $2; exit }' <<< "$cpu_info" || true)
if [[ -z "$mhz" ]]; then
  mhz=$(awk -F ': *' '$1 == "CPU max MHz" { print $2 " (max)"; exit }' <<< "$cpu_info" || true)
fi
ram=$(free -m | awk '$1 == "Mem:" { print $2 " MiB"; exit }' || true)
root_free=$(df -h --output=avail / | awk 'NR == 2 { print $1 }' || true)
temp_free=
if [[ -n "${RUNNER_TEMP:-}" ]]; then
  temp_free=$(df -h --output=avail "$RUNNER_TEMP" | awk 'NR == 2 { print $1 }' || true)
fi
docker_version=$(docker --version 2>/dev/null || true)
summary="Runner: ${arch:-unknown} | CPU: ${model:-unknown} | nproc: ${cores:-unknown} | MHz: ${mhz:-unknown} | RAM: ${ram:-unknown} | Free /: ${root_free:-unknown} | Free RUNNER_TEMP: ${temp_free:-unknown} | Docker: ${docker_version:-unavailable}"
printf '%s\n' "$summary"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  printf '%s\n' "$summary" >> "$GITHUB_STEP_SUMMARY" || true
fi

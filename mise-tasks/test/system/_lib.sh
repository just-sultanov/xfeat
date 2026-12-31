# shellcheck shell=bash

# Shared helpers for system test suites under mise-tasks/test/system/.
# Suite scripts source this file after moving to the repository root.

xfeat_system_error() {
  printf 'xfeat system test: %s\n' "$*" >&2
}

xfeat_system_require_command() {
  if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then
    xfeat_system_error "xfeat_system_require_command requires one command name"
    return 1
  fi
  local command_name="$1"
  if ! command -v "$command_name" >/dev/null 2>&1; then
    xfeat_system_error "missing required command: $command_name"
    return 1
  fi
}

xfeat_system_require_os() {
  if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    xfeat_system_error "xfeat_system_require_os requires <os> [arch|any]"
    return 1
  fi
  local required_os="$1"
  local required_arch="${2:-any}"
  if [ -z "$required_os" ]; then
    xfeat_system_error "xfeat_system_require_os requires a non-empty operating system"
    return 1
  fi
  local actual_os
  actual_os="$(uname -s)"
  if [ "$actual_os" != "$required_os" ]; then
    xfeat_system_error "unsupported operating system: required $required_os, actual $actual_os"
    return 1
  fi
  if [ "$required_arch" != "any" ]; then
    local actual_arch
    actual_arch="$(uname -m)"
    if [ "$actual_arch" != "$required_arch" ]; then
      xfeat_system_error "unsupported architecture: required $required_arch, actual $actual_arch"
      return 1
    fi
  fi
}

xfeat_system_require_device() {
  if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then
    xfeat_system_error "xfeat_system_require_device requires one device path"
    return 1
  fi
  local device_path="$1"
  if [ ! -e "$device_path" ]; then
    xfeat_system_error "missing required device: $device_path"
    return 1
  fi
  if [ ! -c "$device_path" ] && [ ! -b "$device_path" ]; then
    xfeat_system_error "not a device (expected character or block device): $device_path"
    return 1
  fi
}

xfeat_system_require_docker() {
  xfeat_system_require_command docker || return 1
  if ! docker info >/dev/null 2>&1; then
    xfeat_system_error "docker daemon is not available; start Docker and retry"
    return 1
  fi
}

xfeat_system_require_docker_compose() {
  xfeat_system_require_command docker || return 1
  if ! docker compose version >/dev/null 2>&1; then
    xfeat_system_error "docker compose plugin is not available; install Docker Compose v2 and retry"
    return 1
  fi
  if ! docker info >/dev/null 2>&1; then
    xfeat_system_error "docker daemon is not available; start Docker and retry"
    return 1
  fi
}

xfeat_system_random_hex() {
  if [ "$#" -gt 1 ]; then
    xfeat_system_error "xfeat_system_random_hex accepts at most one byte count"
    return 1
  fi
  local byte_count="${1:-16}"
  case "$byte_count" in
    '' | *[!0-9]* | 0*)
      xfeat_system_error "byte count must be a positive integer without leading zeros: $byte_count"
      return 1
      ;;
  esac
  if [ "$byte_count" -lt 1 ]; then
    xfeat_system_error "byte count must be a positive integer without leading zeros: $byte_count"
    return 1
  fi
  xfeat_system_require_command od || return 1
  local random_hex
  if ! random_hex="$(od -An -v -N "$byte_count" -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"; then
    xfeat_system_error "failed to generate random bytes from /dev/urandom"
    return 1
  fi
  local expected_length
  expected_length=$((byte_count * 2))
  if [ "${#random_hex}" -ne "$expected_length" ]; then
    xfeat_system_error "generated random value has unexpected length; expected $expected_length hexadecimal characters"
    return 1
  fi
  case "$random_hex" in
    *[!0-9a-f]*)
      xfeat_system_error "generated random value is not lowercase hexadecimal"
      return 1
      ;;
  esac
  printf '%s\n' "$random_hex"
}

xfeat_system_token() {
  xfeat_system_random_hex 8
}

xfeat_system_secret() {
  xfeat_system_random_hex 24
}

xfeat_system_image() {
  if [ "$#" -ne 1 ]; then
    xfeat_system_error "xfeat_system_image requires one image key: postgres, xtdb, seaweedfs or kafka"
    return 1
  fi
  case "$1" in
    postgres)
      printf '%s\n' 'pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837'
      ;;
    xtdb)
      printf '%s\n' 'ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c'
      ;;
    seaweedfs)
      printf '%s\n' 'chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef'
      ;;
    kafka)
      printf '%s\n' 'apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f'
      ;;
    *)
      xfeat_system_error "unknown image key: $1 (expected postgres, xtdb, seaweedfs or kafka)"
      return 1
      ;;
  esac
}

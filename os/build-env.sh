# Sourced by the os/ scripts: the build container's image (os/Dockerfile.build), tagged with the
# Dockerfile's hash so that a changed Dockerfile gets a new image instead of a stale one.
os_build_image() {
  local dir tag
  dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  tag=gencore-os-build:$(sha256sum "$dir/Dockerfile.build" | cut -c1-12)
  docker image inspect "$tag" >/dev/null 2>&1 || docker build -q -t "$tag" -f "$dir/Dockerfile.build" "$dir" >/dev/null
  echo "$tag"
}

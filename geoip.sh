#!/usr/bin/env bash

# GitHub: https://github.com/Mahyar24/V2Conf
# Mahyar@Mahyar24.com, Sun Nov 13 2022


dat_file_link="https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
dat_file_sha="https://github.com/v2fly/geoip/releases/latest/download/geoip.dat.sha256sum"

dest_dir="/usr/local/share/v2ray"


# Download the latest geoip.dat
function main() {
  if [ ! -d "${dest_dir}" ]; then
    echo "Destination directory ${dest_dir} does not exist." >&2
    exit 1
  fi

  # Fixed /tmp names are unsafe for a privileged script (symlink attacks) and
  # the final move must stay inside one directory: use a private work dir in
  # the destination filesystem with trap-based cleanup.
  work_dir="$(mktemp -d "${dest_dir}/.geoip.XXXXXX")" || {
    echo "Failed to create a temporary directory in ${dest_dir}." >&2
    exit 1
  }
  trap 'rm -rf "${work_dir}"' EXIT

  # Downloading the main file (bounded retries and a bounded per-attempt
  # socket timeout; --tries alone does not bound the wait for a socket)
  if wget -c --tries=50 --timeout=30 -O "${work_dir}/geoip.dat" "${dat_file_link}"; then
    # Downloading the SHA256SUM file
    if wget -c --tries=50 --timeout=30 -O "${work_dir}/geoip.dat.sha256sum" "${dat_file_sha}"; then
      # Verify the digest against the downloaded file directly; never follow
      # arbitrary paths listed inside the checksum file.
      expected="$(head -n1 "${work_dir}/geoip.dat.sha256sum" | awk '{print $1}')"
      actual="$(sha256sum "${work_dir}/geoip.dat" | awk '{print $1}')"
      if [ -n "${expected}" ] && [ "${expected}" = "${actual}" ]; then
        # Same-directory atomic final move; -fT treats the destination as a
        # file, never an unexpected directory
        if mv -fT "${work_dir}/geoip.dat" "${dest_dir}/geoip.dat"; then
          echo "geoip.dat updated successfully."
        else
          echo "Failed to move the file to the correct location." >&2
          exit 1
        fi
      else
        echo "sha256sum check failed" >&2
        exit 1
      fi
    else
      echo "Failed to download the SHA256SUM file." >&2
      exit 1
    fi
  else
    echo "Failed to download the geoip.dat file." >&2
    exit 1
  fi
}

main;

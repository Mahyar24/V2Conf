# V2Conf

V2Conf builds Xray or V2Ray configurations from JSON5 files, measures outbound performance through authenticated loopback probes, and selects the outbound used for fallback routing.

## Installation and running

Install with `pipx install v2conf` (Python 3.10 or newer). Python 3.9 users can use the previous `v2conf==0.2.0` release, which lacks the compatibility and activation changes below. This README describes the current repository.

V2Conf's service-management mode requires a systemd host, an installed core, and administrator permissions to write the active configuration and restart the service. `v2conf --help` and `v2conf --version` do not require elevated privileges. Review the fragments before using an active configuration path.

For Xray, for example, using a shell that can administer the service:

```bash
v2conf ./confs --process-name xray \
  --config-file /usr/local/etc/xray/config.json \
  --num-of-tries 5 --sleep-time 900 \
  --timeout-penalty 10 --ema 8,1.25
```

For the default `v2ray` service use `v2conf ./confs`; the default output is `/usr/local/etc/v2ray/config.json`. By default the CLI looks up a binary named after the service (without `.service`) in `PATH`. For a renamed unit or a different executable, use `--core-binary /path/to/core` to select the binary actually used by the service. Use matching GeoIP assets and an appropriate configuration path. If the service runs as a separate user, provision a configuration file that it can read before first use; V2Conf creates new files with private permissions and preserves existing mode and ownership.

Each evaluation discards one warm-up request and records five full-download attempts per outbound in the example above. The 900-second wait starts after each evaluation, not at the start of it. A failed attempt counts as 10 seconds for scoring. The EMA uses up to eight evaluations, weighting each observation 1.25 times as much as the previous one. Use `--website` to choose a stable URL you control for consistent measurements.

## Core compatibility and safe updates

Configuration acceptance was tested with Xray 26.11.9 and 26.3.27 and V2Fly 5.53.0 and 4.45.2. An isolated Xray test also verified authenticated probe routing. A passing config test does not prove that a remote server uses matching settings or is reachable.

V2Conf preserves user-supplied protocol and transport fields. Xray 26.11.9 rejects some older settings, including `allowInsecure: true`, legacy HTTP/H2 and QUIC transports, `proxySettings`, and legacy top-level reverse. If affected, consult the [Xray release notes](https://github.com/XTLS/Xray-core/releases) and update the relevant configurations explicitly. Settings that still validate, including deprecated WebSocket, HTTPUpgrade, and gRPC, are not automatically replaced.

V2Conf tests generated configurations with the selected core before replacing the active file. A failed validation leaves the old file in place. If activation fails, V2Conf restores the previous file and attempts to restart the old configuration. An optional invalid outbound may be excluded from the generated candidate only when the core identifies it and no known rule or dependency requires it; V2Conf does not silently fall back to direct routing. GeoIP country availability depends on the installed assets. With `--no-geoip`, V2Conf uses RIPE IPv4 prefixes instead and logs when it cannot load the country rule.

## Details

V2Conf expects a directory with this structure from you:
```text
confs/
├── inbounds/
│   └── local-entry.json
├── outbounds/
│   ├── direct.json
│   ├── blocked.json
│   └── remote-primary.json
└── rules/
    └── private.json
```

Put one object in each `.json` file. JSON5 syntax, including comments and trailing commas, is supported. Each inbound, outbound, and rule file needs a non-empty `tag`; tags must be unique within their respective groups. Include a `freedom` outbound and at least one non-backup outbound eligible for probing. Keep the `rules/` directory even if it is empty. The optional `reverse/` directory is for legacy reverse configurations on cores that still accept them.

For example, `outbounds/direct.json`:

```json
{
  "tag": "direct",
  "protocol": "freedom"
}
```

User routing rules take precedence over the country rule and selected fallback for normal client traffic. At startup, V2Conf uses `--default-outbound` if set, or picks a non-backup outbound. Subsequent evaluations prefer a working primary over working backups. If all outbounds fail, V2Conf uses the first ranked outbound, or the explicit default when `--use-default-when-all-down` is set.

Thanks to [Tushar](https://github.com/Mahyar24/V2Conf/pull/2) for adding JSON5 support.


## Usage
```
usage: v2conf [-h] [-c CONFIG_FILE] [-p PROCESS_NAME] [--core-binary CORE_BINARY]
              [--country-code COUNTRY_CODE] [--no-geoip] [-t TIMEOUT] [-w WEBSITE] [-n NUM_OF_TRIES]
              [--timeout-penalty TIMEOUT_PENALTY] [--freedom-tag FREEDOM_TAG] [--default-outbound DEFAULT_OUTBOUND] [--use-default-when-all-down]
              [--backup-outbounds BACKUP_OUTBOUNDS] [--ema EMA] [-s SLEEP_TIME] [-l {debug,info,warning,error,none}] [-q | --log-file LOG_FILE]
              [--jalali] [--stats] [--stats-port STATS_PORT] [--sys-only | --users-only] [-v]
              [path_conf_dir]

positional arguments:
  path_conf_dir         Select configuration directory, default is $PWD.

optional arguments:
  -h, --help            show this help message and exit
  -c CONFIG_FILE, --config-file CONFIG_FILE
                        Select configuration file, default is '/usr/local/etc/v2ray/config.json'.
  -p PROCESS_NAME, --process-name PROCESS_NAME
                        Select the process name, default is 'v2ray'. If you are using 'xray' set it here and in the custom config file path in '-c'
                        flag.
  --core-binary CORE_BINARY
                        Path to the executable for a renamed or custom service unit.
  --country-code COUNTRY_CODE
                        Exclude a country from the list of IPs to be routed; default is 'IR'. (ISO 3166-1 alpha-2)
  --no-geoip            Instead of using V2Ray GeoIP database, downloading IPs from 'ripe.net' (more recent IPs but may slow V2Ray)
  -t TIMEOUT, --timeout TIMEOUT
                        Set the timeout for checking the health of proxies, default is 15 seconds.
  -w WEBSITE, --website WEBSITE
                        Set the website to be used for checking the health of proxies, default is 'https://facebook.com'.
  -n NUM_OF_TRIES, --num-of-tries NUM_OF_TRIES
                        Set the number of tries for checking the health of proxies, default is 10.
  --timeout-penalty TIMEOUT_PENALTY
                        Converting timeouts to latency by this factor (in seconds), DISABLED by default.
  --freedom-tag FREEDOM_TAG
                        Explicitly set the tag for the freedom (direct) outbound.
  --default-outbound DEFAULT_OUTBOUND
                        Default outbound to use for first configuration file.
  --use-default-when-all-down
                        If all outbounds are down, use the default outbound instead of the first ranked outbound.
  --backup-outbounds BACKUP_OUTBOUNDS
                        Choosing a list of outbounds to be only used as backups in case of other outbounds failure.
  --ema EMA             Instead of choosing OutBound based on latest evaluation, rank based on exponential moving average of last Nth tests and
                        smoothing variable. (e.g. --ema 10,2.5) DISABLED by default.
  -s SLEEP_TIME, --sleep-time SLEEP_TIME
                        Set the sleep time between each checkup, default is 1,800s. (in seconds)
  -l {debug,info,warning,error,none}, --log-level {debug,info,warning,error,none}
                        Set the V2Ray log level, default is 'warning'.
  -q, --quiet           No log file (V2Conf). (printing to stdout anyway)
  --log-file LOG_FILE   Path for V2Conf log file. default is '$PWD/V2Conf.log'
  --jalali              Use Jalali datetime for V2Conf logging
  --stats               Activating traffic statistics
  --stats-port STATS_PORT
                        Set the port for statistics API. Default is: 10085
  --sys-only            Only system traffic statistics
  --users-only          Only users traffic statistics
  -v, --version         Show version and exit.

Written by: Mahyar Mahdavi <Mahyar@Mahyar24.com>. License: GNU GPLv3. Source Code: <https://github.com/mahyar24/V2Conf>. Reporting Bugs and PRs are
welcomed. :)

```
## More Tools
Check out these Gist files for more tools:

- [V2Ray-Traffic](https://gist.github.com/Mahyar24/0751f08969ccb0aab54ae80a0f80daff) - a script for monitoring V2Ray traffic.
- [V2Ray-Abnormal](https://gist.github.com/Mahyar24/d712a30a35576e5b8584c562e15e550c) - a script for monitoring V2Ray abnormal IP connections.
- [V2Ray-Abnormal-Polars](https://gist.github.com/Mahyar24/ff11ed7973bbe3a37b1caedef40ff850) - a script for monitoring V2Ray abnormal IP connections implemented with Polars.
- [V2Ray-IP-GeoLocation](https://gist.github.com/Mahyar24/1e04c46b27314de0475a4b9f72b3285f) - a script for checking IP GeoLocations of users. 

## Contributing
Pull requests are welcome. For major changes, please open an issue first to discuss what you would like to change.

Contact me: <OSS@Mahyar24.com> :)

## License
[GNU GPLv3](https://choosealicense.com/licenses/gpl-3.0/)

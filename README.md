# HEXACLOUD

Stress / DDoS / recon engine. One static Go binary, zero runtime deps.

## Build
    make
    # or
    go build -o spurt .

## Run
    ./spurt                       # TUI
    ./spurt --web :8080           # browser dashboard
    ./spurt --url target.com --mode http --adaptive

## Modes
`http` `node` `rudy` `pipeline` `range` `mc` `bedrock` `tcp` `udp` `syn` `slow`

## Workflow
1. `HOST RECON` — WAF, stack, open ports, endpoint latency
2. `ORIGIN FIND` — confirmed origin IP behind Cloudflare (crt.sh + SPF + MX, CDN filtered, body-hash confirmed)
3. attack: `--origin-ip <ip> --host-header <domain> --adaptive`

## Requires
`ulimit -n 1000000`. `syn` needs root. Run from a VPS, not a home line.

## License
GPL-3.0-or-later, derivative of zer-far/spurt.

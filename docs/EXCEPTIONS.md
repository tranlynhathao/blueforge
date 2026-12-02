# Accepted control exceptions

Each exception names the control, the reason, the compensating controls, an
owner and a review date. Controls reference exceptions by ID (`exception:` in
`controls/*.yaml`); the runner marks the affected observation as exempt rather
than passing it silently.

## EXC-001: edge container root filesystem is writable

| | |
|---|---|
| Control | CTR-001, observation "edge: read-only root filesystem" |
| Reason | The OWASP CRS image renders Nginx and ModSecurity configuration at start-up: `envsubst` writes into `/etc/nginx`, and the CRS scripts edit `/etc/modsecurity.d/setup.conf` and `/opt/owasp-crs/crs-setup.conf` in place with `sed -i` and `ed`. A read-only root filesystem makes the container fail at start. |
| Compensating controls | Runs as `nginx` (UID 101), `cap_drop: ALL`, `no-new-privileges`, no host mounts, 256 MiB / 256 PIDs limits, `/tmp` on tmpfs. All verified by CTR-001. |
| Residual risk | Code execution inside Nginx could alter its own configuration or rules until the container is recreated. Detection: DRF-001 compares the running container definition, not files inside it, so it would **not** see such a change. |
| Removal plan | Render the configuration at image build time (or in an init container writing to a tmpfs volume) and run the edge with `read_only: true`. |
| Owner | Project owner |
| Review by | 2027-01-31 |

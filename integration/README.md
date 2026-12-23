# Cross-repo integration check
`e2e.py <pairing_code> <control_plane_log>` drives a running control plane (:3000) and a running host agent (gateway 127.0.0.1:8443,
`host-agent/docs/dev-config.yaml`) as 4 scripted users. Needs the host-agent repo's `scripts/e2e_demo_client.py` and a non-root `dttest`
account as described in host-agent docs. Sandbox-specific paths are hard-coded; adapt them for your machine.

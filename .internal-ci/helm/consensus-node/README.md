# consensus-node Helm Chart

## Launch a node.

The example node will be `consensus-node-1`

### Required Secrets

__Ledger Distribution__

Configuration for AWS S3 bucket used to store the ledger.

The name should be prefixed with the name of the helm release (`consensus-node-1`).

```yaml
apiVersion: v1
kind: Secret
type: Opaque
metadata:
  name: consensus-node-1-ledger-distribution
stringData:
  AWS_ACCESS_KEY_ID: <key id>
  AWS_SECRET_ACCESS_KEY: <access key>
  AWS_REGION: eu-west-2
  # bucket name
  LEDGER_DISTRIBUTION_S3_BUCKET: ledger.mainnet.mobilecoinww.com
  # s3 url to bucket
  MC_DEST: s3://ledger.mainnet.mobilecoinww.com/node1.prod.mobilecoinww.com?region=eu-west-2
  # HTTP path to s3 bucket - may be behind a CDN
  MC_TX_SOURCE_URL: https://ledger.mobilecoinww.com/node1.prod.mobilecoinww.com/
```

__Message Signer Private Key__

The private key for peer communication.

The name should be prefixed with the name of the helm release (`consensus-node-1`).

```yaml
apiVersion: v1
kind: Secret
type: Opaque
metadata:
  name: consensus-node-1-msg-signer-key
stringData:
  MC_MSG_SIGNER_KEY: <private key>
```

### Required ConfigMaps

__Tokens Config__

The tokens config is shared by all consensus nodes on the network. It only needs to be installed once and should be named `tokens-config`

```yaml
apiVersion: v1
 kind: ConfigMap
metadata:
  name: tokens-config
data:
  tokens.signed.json: |
    {
      <tokens config>
    }
```
__Network Config__

Network Config can be the same for every node. It lists all the peers of the network and their message public keys, and may include the node itself: a node takes itself out of the peers, the quorum set and `tx_source_urls`, and lowers the threshold of each quorum set it was a member of by one. So for nodes that each need 7 of the 9 others to agree, list all 10 with a threshold of 8.

Each node still needs its own ConfigMap, even when the content is the same. The name should be prefixed with the name of the helm release (`consensus-node-1`).

```yaml
apiVersion: v1
 kind: ConfigMap
metadata:
  name: consensus-node-1-network-config
data:
  network.json: |-
    {
      "version": 2,
      "broadcast_peers": [
        "mcp://<peer hostname>:443/?consensus-msg-key=<message public key>"
      ],
      "quorum_set": {
        "members": [
          {
            "args": "<peer responder id>",
            "type": "Node"
          }
        ],
        "threshold": 8
      },
      "tx_source_urls": {
        "<peer responder id>": "<url of that peer's ledger archive>"
      }
    }
```

A peer responder id is the `<peer hostname>:443` of that peer's entry in `broadcast_peers`. For the node itself, it has to match the chart's `node.config.peerHostname`.

### Helm chart

Set up values yaml:
```yaml
mobilecoin:
  network: main
  partner: mc

node:
  config:
    clientHostname: node1.prod.mobilecoinww.com
    peerHostname: peer1.prod.mobilecoinww.com
```

Launch Helm chart

```sh
helm upgrade consensus-node-1 oci://ghcr.io/mobilecoin/charts/consensus-node \
  -i -n <namespace> --version <semver> -f values.yaml
```

### Peer authentication

A consensus node sends a signed token with every call it makes to a peer. The token is signed with the node's message signing key, so the receiving node can check it against the `consensus-msg-key` it has for that peer in its network config.

`node.config.peerAuth` selects what a node does with the calls it receives on its peer port:

| Value | Calls without a valid token |
|---|---|
| `off` | Let through. Tokens are not looked at. |
| `log` (default) | Let through, and counted. |
| `enforce` | Rejected. |

Before setting `enforce`, check that every one of your peers sends valid tokens:

- `consensus_service_peer_auth_successes{peer="<peer responder id>"}` counts the calls with a valid token from each peer in `broadcast_peers` and `known_peers`. A peer that stays at 0 is not sending valid tokens, or does not call this node at all.
- `consensus_service_peer_auth_failures{reason="..."}` counts the calls that would be rejected. `missing` is a caller that sends no token, such as a node on an older release. `clock_skew` means the clocks of the two nodes are more than 5 minutes apart. `clock_unavailable` means this node could not read its own clock. `unknown_peer` is a node that calls this node but is not in its network config: add it to `known_peers` before enforcing, or its calls are rejected. The metric gives only the reason; which node it is appears in the node's debug log.

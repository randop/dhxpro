# dhxpro

dhxpro is a static ARMv7-A musl DHCPv4 server for embedded Linux. All DHCP
packet I/O is performed through Linux `io_uring`; all reservations, leases and
allocator state live in FeOxDB. There is no DHCP socket or storage fallback.
Local management uses a separate Unix-socket control channel owned by the
service.

The primary target is the Luckfox Pico Pro / Max running a Buildroot kernel
with `io_uring` enabled.

The project builds two static executables from one crate:

- `dhxpro` is the DHCP service. It takes only `--config` and has no
  subcommands. While it runs it serves a local management RPC on a Unix
  domain socket; the control channel is not a command-line surface.
- `dhxtool` is the administration CLI: reservation management, lease
  inspection, runtime status, configuration checks, readiness probes, smoke
  tests and small utilities. Reservation commands use the running service's
  control socket when it is available and otherwise work offline while the
  service is stopped.

## Architecture

- `src/net.rs` owns the UDP socket, `IP_PKTINFO` ancillary data, io_uring
  `RECVMSG`/`SENDMSG`/`TIMEOUT`/`ASYNC_CANCEL` operations, send buffer
  lifetimes, signal-driven shutdown and operation cancellation.
- `src/dhcp.rs` is a purpose-built DHCPv4 codec. It parses and validates
  packets and builds OFFER, ACK, NAK and INFORM replies without a DHCP crate
  dependency. It performs no network I/O.
- `src/server.rs` implements subnet/relay selection and the DHCP state machine.
- `src/alloc.rs` applies one eligibility policy to incremental and random
  allocation, reservations, offers, renewals, releases, declines and expiry.
- `src/storage/` wraps FeOxDB in a single-writer coordinator with an exclusive
  process lock and a durable redo journal.
- `src/config.rs` validates the complete YAML document before any network or
  storage I/O.
- `src/main.rs` is the `dhxpro` service entry point: load the configuration,
  run the readiness checks, open the store, bind DHCP, start the control
  channel and HTTP adapter, then serve.
- `src/api/` maps HTTP management routes to the Unix control protocol; it does
  not touch DHCP state or FeOxDB directly.
- `src/admin.rs` holds the reservation management logic (validation and
  durable journaled mutations). It is shared by the control channel, the
  offline `dhxtool` path and the service's tests.
- `src/control.rs` is the local Unix-socket RPC between `dhxpro` and
  `dhxtool`. It uses length-prefixed postcard frames, applies mutations under
  the same server state lock the io_uring loop uses, streams reservation
  snapshots after releasing that lock, and streams lease pages without sorting.
- `src/uring.rs` owns cancellable `io_uring` `RECV`/`SEND` operations used by
  the record-list control streams.
- `src/tool/` is the `dhxtool` CLI: `main.rs` (argument parsing and error
  reporting), `reservation.rs`, `lease.rs`, `listing.rs` (shared incremental
  output and cancellation) and `utility.rs`.

`dhxtool preflight` and `dhxtool smoke-test` create an io_uring instance,
verify `RECVMSG`, `SENDMSG`, `RECV`, `SEND`, `TIMEOUT`, `ASYNC_CANCEL` and
`IP_PKTINFO`, and perform a loopback exchange. `dhxpro` runs the same probe at startup, before
opening the store and binding port 67, and fails startup if any capability is
unavailable. Required capabilities are never replaced by another backend.

## HTTP management API

`src/api/` exposes a small HTTP/1.1 interface on loopback (`127.0.0.1:8080`
by default; `DHXPRO_API_BIND` overrides the address). The API process is an
adapter only: each HTTP request connects to the configured Unix control
socket, completes protocol-v1 handshake, and maps the route to the existing
`Request`/`Response` vocabulary. It never accesses FeOxDB or `DhcpServer`
directly. Reservation and lease listing are received through
`ControlClient::stream_reservations` and `ControlClient::stream_leases`,
which use the existing cancellable `io_uring` receive path. The API is disabled unless `DHXPRO_API_TOKEN` is set to a secret of at least
32 bytes. Requests require `Authorization: Bearer <token>`. The default bind
is `127.0.0.1:8080`; `DHXPRO_API_BIND` can override it, but non-loopback
binds should be placed behind TLS and an authenticated reverse proxy.

### **HTTP REST API**

```
flowchart TD
    A["dhxpro daemon startup"] --> B["Load configuration and run preflight"]
    B --> C["Initialize DHCP server and storage"]
    C --> D["Bind DHCP UDP socket"]
    D --> E["Start ControlServer"]
    E --> F["Start HTTP ApiServer"]

    F --> G{"DHXPRO_API_TOKEN configured?"}
    G -->|No| H["HTTP API disabled"]
    G -->|Yes| I["Validate token: minimum 32 bytes"]

    I --> J["Bind HTTP listener<br/>Default: 127.0.0.1:8080"]
    J --> K["Non-blocking TCP accept loop"]
    K --> L["Spawn HTTP request worker"]

    L --> M["Parse HTTP/1.1 request<br/>JSON / 64 KiB maximum"]
    M --> N{"Valid HTTP request?"}
    N -->|No| O["400 Bad Request"]
    N -->|Yes| P{"Valid Bearer token?"}

    P -->|No| Q["401 Unauthorized"]
    P -->|Yes| R["Connect ControlClient<br/>Unix Domain Socket"]

    R --> S["Control protocol v1<br/>Hello handshake"]
    S --> T{"Handshake successful?"}
    T -->|No| U["Return error response"]
    T -->|Yes| V["Route HTTP request"]

    V --> W{"HTTP method and path"}

    W -->|GET /health| H1["Health response"]
    W -->|GET /v1/status| H2["Request status"]
    W -->|GET /v1/reservations| H3["List reservations"]
    W -->|GET /v1/leases| H4["List leases"]

    W -->|POST /v1/reservations| H5["Add reservation"]
    W -->|PUT /v1/reservations/{mac}| H6["Update reservation"]
    W -->|POST .../{mac}/enable| H7["Enable reservation"]
    W -->|POST .../{mac}/disable| H8["Disable reservation"]
    W -->|DELETE .../{mac}/{subnet}| H9["Remove reservation"]

    W -->|Unknown route| NF["404 Not Found"]

    H1 --> RESP["Serialize JSON HTTP response"]
    H2 --> CS["ControlServer"]
    H3 --> UR["io_uring streaming"]
    H4 --> UR
    H5 --> CS
    H6 --> CS
    H7 --> CS
    H8 --> CS
    H9 --> CS

    UR --> CS
    CS --> DS["DhcpServer"]
    DS --> DB["FeOxDB storage"]
    DB --> CS
    CS --> RESP

    RESP --> END["Close HTTP connection"]
    O --> END
    Q --> END
    U --> END
    NF --> END

    style DB fill:#dcefe2,stroke:#388e5c,color:#163d27
    style UR fill:#dce8fa,stroke:#3976ba,color:#17365d
    style RESP fill:#e8e1fa,stroke:#7956b3,color:#30204b
```

### **Control socket and io_uring request sequence**

FeOxDBio_uringDhcpServerControlServerUnix Domain SocketControlClientHTTP API WorkerHTTP ClientFeOxDBio_uringDhcpServerControlServerUnix Domain SocketControlClientHTTP API WorkerHTTP Client#chatgpt-mermaid-\_r_p5\_{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;fill:rgb(237, 237, 237);}@keyframes edge-animation-frame{from{stroke-dashoffset:0;}}@keyframes dash{to{stroke-dashoffset:0;}}#chatgpt-mermaid-\_r_p5\_ .edge-animation-slow{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 50s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_p5\_ .edge-animation-fast{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 20s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_p5\_ .error-icon{fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_p5\_ .error-text{fill:rgb(237, 237, 237);stroke:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_p5\_ .edge-thickness-normal{stroke-width:1px;}#chatgpt-mermaid-\_r_p5\_ .edge-thickness-thick{stroke-width:3.5px;}#chatgpt-mermaid-\_r_p5\_ .edge-pattern-solid{stroke-dasharray:0;}#chatgpt-mermaid-\_r_p5\_ .edge-thickness-invisible{stroke-width:0;fill:none;}#chatgpt-mermaid-\_r_p5\_ .edge-pattern-dashed{stroke-dasharray:3;}#chatgpt-mermaid-\_r_p5\_ .edge-pattern-dotted{stroke-dasharray:2;}#chatgpt-mermaid-\_r_p5\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_p5\_ .marker.cross{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_p5\_ svg{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;}#chatgpt-mermaid-\_r_p5\_ p{margin:0;}#chatgpt-mermaid-\_r_p5\_ .actor{stroke:rgb(31, 78, 148);fill:rgb(9, 23, 44);stroke-width:1;}#chatgpt-mermaid-\_r_p5\_ rect.actor.outer-path[data-look="neo"]{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_p5\_ rect.note[data-look="neo"]{stroke:rgb(58, 132, 63);fill:rgb(48, 48, 48);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_p5\_ text.actor>tspan{fill:rgb(237, 237, 237);stroke:none;}#chatgpt-mermaid-\_r_p5\_ .actor-line{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_p5\_ .innerArc{stroke-width:1.5;stroke-dasharray:none;}#chatgpt-mermaid-\_r_p5\_ .messageLine0{stroke-width:1.5;stroke-dasharray:none;stroke:rgb(154, 154, 154);}#chatgpt-mermaid-\_r_p5\_ .messageLine1{stroke-width:1.5;stroke-dasharray:2,2;stroke:rgb(154, 154, 154);}#chatgpt-mermaid-\_r_p5\_ [id$="-arrowhead"] path{fill:rgb(154, 154, 154);stroke:rgb(154, 154, 154);}#chatgpt-mermaid-\_r_p5\_ .sequenceNumber{fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_p5\_ [id$="-sequencenumber"]{fill:rgb(154, 154, 154);}#chatgpt-mermaid-\_r_p5\_ [id$="-crosshead"] path{fill:rgb(154, 154, 154);stroke:rgb(154, 154, 154);}#chatgpt-mermaid-\_r_p5\_ .messageText{fill:rgb(237, 237, 237);stroke:none;}#chatgpt-mermaid-\_r_p5\_ .labelBox{stroke:rgba(255, 255, 255, 0.15);fill:rgb(0, 0, 0);filter:none;}#chatgpt-mermaid-\_r_p5\_ .labelText,#chatgpt-mermaid-\_r_p5\_ .labelText>tspan{fill:rgb(237, 237, 237);stroke:none;}#chatgpt-mermaid-\_r_p5\_ .loopText,#chatgpt-mermaid-\_r_p5\_ .loopText>tspan{fill:rgb(237, 237, 237);stroke:none;}#chatgpt-mermaid-\_r_p5\_ .sectionTitle,#chatgpt-mermaid-\_r_p5\_ .sectionTitle>tspan{fill:rgb(237, 237, 237);stroke:none;}#chatgpt-mermaid-\_r_p5\_ .loopLine{stroke-width:2px;stroke-dasharray:2,2;stroke:rgba(255, 255, 255, 0.15);fill:rgba(255, 255, 255, 0.15);}#chatgpt-mermaid-\_r_p5\_ .note{stroke:rgb(58, 132, 63);fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_p5\_ .noteText,#chatgpt-mermaid-\_r_p5\_ .noteText>tspan{fill:rgb(237, 237, 237);stroke:none;font-weight:normal;}#chatgpt-mermaid-\_r_p5\_ .activation0{fill:rgb(48, 48, 48);stroke:hsl(0, 0%, 8.8235294118%);}#chatgpt-mermaid-\_r_p5\_ .activation1{fill:rgb(48, 48, 48);stroke:hsl(0, 0%, 8.8235294118%);}#chatgpt-mermaid-\_r_p5\_ .activation2{fill:rgb(48, 48, 48);stroke:hsl(0, 0%, 8.8235294118%);}#chatgpt-mermaid-\_r_p5\_ .actorPopupMenu{position:absolute;}#chatgpt-mermaid-\_r_p5\_ .actorPopupMenuPanel{position:absolute;fill:rgb(9, 23, 44);box-shadow:0px 8px 16px 0px rgba(0,0,0,0.2);filter:drop-shadow(3px 5px 2px rgb(0 0 0 / 0.4));}#chatgpt-mermaid-\_r_p5\_ .actor-man circle,#chatgpt-mermaid-\_r_p5\_ line{fill:rgb(9, 23, 44);stroke-width:2px;}#chatgpt-mermaid-\_r_p5\_ g rect.rect{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_p5\_ .node .neo-node{stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].node rect,#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].cluster rect,#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].node polygon{stroke:url(#chatgpt-mermaid-\_r_p5\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].swimlane.cluster rect{filter:none;}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].node path{stroke:url(#chatgpt-mermaid-\_r_p5\_-gradient);stroke-width:1px;}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].node .outer-path{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].node .neo-line path{stroke:rgb(31, 78, 148);filter:none;}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].node circle{stroke:url(#chatgpt-mermaid-\_r_p5\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].node circle .state-start{fill:#000000;}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].icon-shape .icon{fill:url(#chatgpt-mermaid-\_r_p5\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_p5\_ [data-look="neo"].icon-shape .icon-neo path{stroke:url(#chatgpt-mermaid-\_r_p5\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_p5\_ :root{--mermaid-font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";}Control protocol handshake completedalt[Status or reservation mutation][Reservation listing][Lease listing]HTTP/1.1 + JSON + Bearer Token1Parse request and validate token2Connect(control_socket)3Open UnixStream4Establish connection5Hello(protocol = 1)6Hello(protocol = 1, version, pid)7Send control Request8Postcard framed request9Forward request10Execute operation under shared mutex11Read or modify persistent state12Operation result13Result14Control Response15Decoded result16list_reservations()17Initialize ControlSocketUring18ListReservations request19Forward request20Read reservation records21Scan reservation records22Reservation records23Send reservation chunks24Receive io_uring frames25Decode complete records26Reservation collection27list_leases()28Initialize ControlSocketUring29ListLeases request30Forward request31Read lease records32Scan lease records33Lease records34Send lease chunks35Receive io_uring frames36Decode complete records37Lease collection38Serialize JSON response39HTTP status + JSON body40Close connection41

### **Architectural boundaries**

\#chatgpt-mermaid-\_r_pc\_{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;fill:rgb(237, 237, 237);}@keyframes edge-animation-frame{from{stroke-dashoffset:0;}}@keyframes dash{to{stroke-dashoffset:0;}}#chatgpt-mermaid-\_r_pc\_ .edge-animation-slow{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 50s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_pc\_ .edge-animation-fast{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 20s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_pc\_ .error-icon{fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_pc\_ .error-text{fill:rgb(237, 237, 237);stroke:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ .edge-thickness-normal{stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ .edge-thickness-thick{stroke-width:3.5px;}#chatgpt-mermaid-\_r_pc\_ .edge-pattern-solid{stroke-dasharray:0;}#chatgpt-mermaid-\_r_pc\_ .edge-thickness-invisible{stroke-width:0;fill:none;}#chatgpt-mermaid-\_r_pc\_ .edge-pattern-dashed{stroke-dasharray:3;}#chatgpt-mermaid-\_r_pc\_ .edge-pattern-dotted{stroke-dasharray:2;}#chatgpt-mermaid-\_r_pc\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_pc\_ .marker.cross{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_pc\_ svg{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;}#chatgpt-mermaid-\_r_pc\_ p{margin:0;}#chatgpt-mermaid-\_r_pc\_ .label{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ .cluster-label text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ .cluster-label span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ .cluster-label span p{background-color:transparent;}#chatgpt-mermaid-\_r_pc\_ .label text,#chatgpt-mermaid-\_r_pc\_ span{fill:rgb(237, 237, 237);color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ .node rect,#chatgpt-mermaid-\_r_pc\_ .node circle,#chatgpt-mermaid-\_r_pc\_ .node ellipse,#chatgpt-mermaid-\_r_pc\_ .node polygon,#chatgpt-mermaid-\_r_pc\_ .node path{fill:rgb(9, 23, 44);stroke:rgb(31, 78, 148);stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ .rough-node .label text,#chatgpt-mermaid-\_r_pc\_ .node .label text,#chatgpt-mermaid-\_r_pc\_ .image-shape .label,#chatgpt-mermaid-\_r_pc\_ .icon-shape .label{text-anchor:middle;}#chatgpt-mermaid-\_r_pc\_ .node .katex path{fill:#000;stroke:#000;stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ .rough-node .label,#chatgpt-mermaid-\_r_pc\_ .node .label,#chatgpt-mermaid-\_r_pc\_ .image-shape .label,#chatgpt-mermaid-\_r_pc\_ .icon-shape .label{text-align:center;}#chatgpt-mermaid-\_r_pc\_ .node.clickable{cursor:pointer;}#chatgpt-mermaid-\_r_pc\_ .root .anchor path{fill:rgb(175, 175, 175)!important;stroke-width:0;stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_pc\_ .arrowheadPath{fill:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_pc\_ .edgePath .path{stroke:rgb(175, 175, 175);stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ .flowchart-link{stroke:rgb(175, 175, 175);fill:none;}#chatgpt-mermaid-\_r_pc\_ .edgeLabel{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_pc\_ .edgeLabel p{background-color:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_pc\_ .edgeLabel rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_pc\_ .labelBkg{background-color:rgba(0, 0, 0, 0.5);}#chatgpt-mermaid-\_r_pc\_ .cluster rect{fill:rgb(48, 48, 48);stroke:rgba(255, 255, 255, 0.15);stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ .cluster text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ .cluster span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ div.mermaidTooltip{position:absolute;text-align:center;max-width:200px;padding:2px;font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:12px;background:rgb(48, 48, 48);border:1px solid rgba(255, 255, 255, 0.15);border-radius:2px;pointer-events:none;z-index:100;}#chatgpt-mermaid-\_r_pc\_ .flowchartTitleText{text-anchor:middle;font-size:18px;fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_pc\_ rect.text{fill:none;stroke-width:0;}#chatgpt-mermaid-\_r_pc\_ .icon-shape,#chatgpt-mermaid-\_r_pc\_ .image-shape{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_pc\_ .icon-shape p,#chatgpt-mermaid-\_r_pc\_ .image-shape p{background-color:rgb(0, 0, 0);padding:2px;}#chatgpt-mermaid-\_r_pc\_ .icon-shape .label rect,#chatgpt-mermaid-\_r_pc\_ .image-shape .label rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_pc\_ .label-icon{display:inline-block;height:1em;overflow:visible;vertical-align:-0.125em;}#chatgpt-mermaid-\_r_pc\_ .node .label-icon path{fill:currentColor;stroke:revert;stroke-width:revert;}#chatgpt-mermaid-\_r_pc\_ .node .neo-node{stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].node rect,#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].cluster rect,#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].node polygon{stroke:url(#chatgpt-mermaid-\_r_pc\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].swimlane.cluster rect{filter:none;}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].node path{stroke:url(#chatgpt-mermaid-\_r_pc\_-gradient);stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].node .outer-path{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].node .neo-line path{stroke:rgb(31, 78, 148);filter:none;}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].node circle{stroke:url(#chatgpt-mermaid-\_r_pc\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].node circle .state-start{fill:#000000;}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].icon-shape .icon{fill:url(#chatgpt-mermaid-\_r_pc\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_pc\_ [data-look="neo"].icon-shape .icon-neo path{stroke:url(#chatgpt-mermaid-\_r_pc\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_pc\_ .node text{font-size:14px;font-weight:600;letter-spacing:normal;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_pc\_ .edgeLabels text{font-size:13px;font-weight:600;letter-spacing:-0.08px;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_pc\_ .node tspan[font-weight="normal"],#chatgpt-mermaid-\_r_pc\_ .edgeLabels tspan[font-weight="normal"]{font-weight:600;}#chatgpt-mermaid-\_r_pc\_ .edgeLabel .label rect{opacity:1;rx:13px;ry:13px;fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ .node rect,#chatgpt-mermaid-\_r_pc\_ .node circle,#chatgpt-mermaid-\_r_pc\_ .node ellipse,#chatgpt-mermaid-\_r_pc\_ .node polygon,#chatgpt-mermaid-\_r_pc\_ .node path{fill:rgb(0, 40, 77);stroke:rgba(255, 255, 255, 0.1);stroke-width:1px;}#chatgpt-mermaid-\_r_pc\_ .node rect{rx:16px;ry:16px;}#chatgpt-mermaid-\_r_pc\_ .mermaid-decision .label-container{fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-dasharray:2,2;}#chatgpt-mermaid-\_r_pc\_ .edgePaths .flowchart-link{stroke:rgb(175, 175, 175);stroke-width:1px;stroke-linecap:round;stroke-linejoin:round;}#chatgpt-mermaid-\_r_pc\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_pc\_ :root{--mermaid-font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";}Existing DHCP backendControl IPC layersrc/apiExternal interfaceShared DhcpServermutexDHCP serviceFeOxDBio_uring transportControlClientUnix Domain SocketControlServerTCP HTTP listenerBearer authenticationHTTP routerJSON serializationHTTP REST clients

The HTTP API is an adapter, not another backend. It never accesses FeOxDB directly or independently modifies DHCP state. All management operations go through the existing versioned Unix domain control protocol. Reservation and lease listings retain the existing `io_uring` streaming transport.

## Storage model

MAC addresses are normalized to 12 lowercase hexadecimal characters. The
record keys are exactly:

| Record | Key |
| --- | --- |
| Reservation | `dhxpro:reservation:v1:<machex>` |
| Lease | `dhxpro:lease:v1:<machex>` |
| IP owner index | `dhxpro:ip-owner:v1:<ipv4>` |
| Subnet cursor | `dhxpro:subnet:v1:<subnet-id>` |
| Journal intent | `dhxpro:txn:v1:<sequence>` |

Subnet IDs and DHCP client identifiers are fields inside the record value,
never part of a reservation or lease key suffix. A single MAC can hold
independent `entries_by_subnet` entries for multiple subnet scopes while
retaining exactly one reservation key and one lease key.

Multi-key changes use this protocol:

1. Write and flush a versioned intent containing every put/delete.
2. Apply the operations idempotently.
3. Flush the applied state.
4. Retire the intent and flush the retirement.

Any intent left by a crash is replayed at startup before traffic is served.
After replay, the server checks ownership, lease and reservation consistency
and refuses to serve if problems remain. A DHCPACK is emitted only after lease
and IP-owner state have been durably flushed. Storage failures stop new
allocations until replay succeeds.

FeOxDB has no cross-process lock, so dhxpro takes a non-blocking exclusive
`flock` on `<store>.lock`. Offline `dhxtool` commands that open the store
(`preflight`, `smoke-test`, and `reservation ...` when the service is not
running) take the same lock, so the service and those commands cannot run
against the same store simultaneously. When the lock is held, `dhxtool` fails
with the holder's PID (read from the lock file) and a reminder to stop the
service first.

The service remains the only process that writes the store. While it runs,
`dhxtool reservation`, `dhxtool lease` and `dhxtool status` connect to the
service-owned Unix socket instead of opening FeOxDB. `dhxpro` handles those
requests on a dedicated control thread and locks the in-process `DhcpServer`
while a request runs, so DHCP packet handling and reservation changes never
observe partially applied state. The single-writer coordinator, durable redo
journal and exclusive store lock are unchanged. The io_uring event loop never
holds the state lock while waiting for completions, so management stays
responsive between packets.

The control listener, handshake and small management RPCs use
`std::os::unix::net` streams on the dedicated control thread. Reservation and
lease listing use `io_uring` `RECV`/`SEND` operations on both `dhxpro` and
`dhxtool`; the rest of the DHCP io_uring event loop remains independent. Each
stream operation has a short ring timeout so daemon shutdown and client
cancellation can cancel and reap outstanding socket operations. The wire
format is one 4-byte big-endian length followed by a postcard-encoded request
or response.

The first frame must be a protocol handshake; `dhxtool` refuses to operate
against a different control protocol version. Both binaries must be upgraded
together to use protocol v1. The protocol version remains 1 unless the user
explicitly commands a change; feature work does not bump it. Frames are capped
at 1 MiB, and the daemon allows
about five seconds to receive each complete request. Reservation listings
stream a consistent snapshot sorted by MAC. Lease listings do not sort and are
not a point-in-time snapshot: the daemon fetches bounded pages in store key
order, releases the state lock, sends each page, and repeats. Large records are
split across frames. `dhxtool` decodes and renders records incrementally rather
than collecting the complete response. Ctrl+C or SIGTERM cancels the
client-side read and closes the socket; process termination also closes the
socket, causing the daemon to stop its pending send. The daemon checks its
shutdown flag during the stream and cancels pending ring operations before
releasing their buffers.

The socket defaults to `/run/dhxpro.sock` and has mode `0600`. The daemon
also checks that each connecting peer has the same effective UID before reading
its requests. A stale socket left by a crashed process is replaced; a live
socket or a file that is not a socket is never removed.

## Build

Host debug and tests:

```sh
cargo build
cargo test
cargo clippy --all-targets
```

Static ARMv7-A musl release:

```sh
scripts/bootstrap-arm-musl.sh   # once, downloads the musl.cc toolchain
scripts/arm-release.sh          # checks the ARM io_uring ABI before building
scripts/check-static-arm.sh
```

The ABI check requires Python 3, libclang and `bindgen-cli` 0.69.4
(`cargo install bindgen-cli --version 0.69.4 --locked`). It retains the C-header
assertions and compares the selected Rust bindings with ARM-generated bindings
for sizes, alignments, and non-padding field offsets and widths.

The resulting binaries are
`target/armv7-unknown-linux-musleabihf/release/dhxpro` and
`target/armv7-unknown-linux-musleabihf/release/dhxtool`. The check script
verifies both (or the paths given as arguments) and requires an `ELF32` ARM
file with no `INTERP` and no `NEEDED` entries.

`io-uring` 0.7.15 only ships prebuilt ABI definitions for 64-bit architectures.
The ARM build therefore sets `--cfg io_uring_skip_arch_check`. This is used
only after `scripts/check-io-uring-abi.sh` confirms that the core io_uring
kernel structs have identical sizes, alignments and field offsets on ARMv7.
Do not remove that check when updating the io-uring crate.

FeOxDB is pinned to `=0.6.0` with default features disabled and the
`io_uring`, `persistent` and `system-alloc` features enabled. jemalloc is not
part of this build.

## Target compatibility

The static ARMv7-A release builds two binaries: `dhxpro` at **1,088,312
bytes** and `dhxtool` at **1,047,360 bytes**, both stripped `ELF32` ARM EABI5,
statically linked, with no interpreter or `NEEDED` entries. Each statically
links FeOxDB and io_uring.

ARM test binaries also cross-compile; run them with the toolchain on `PATH`
(the release script adds it automatically):

```sh
export PATH="$HOME/opt/armv7l-linux-musleabihf-cross/bin:$PATH"
cargo test --no-run --target armv7-unknown-linux-musleabihf
```

Target requirements and assumptions:

- ARMv7-A, little-endian, EABI5 hard-float, static musl runtime.
- Linux kernel with `CONFIG_IO_URING=y` and the `RECVMSG`, `SENDMSG`, `RECV`,
  `SEND`, `TIMEOUT` and `ASYNC_CANCEL` operations used by DHCP and control I/O.
- `IP_PKTINFO` ancillary data on the DHCP receive path.
- A writable persistent filesystem for `storage.path`; the store file is
  preallocated to `storage.file_size_mib` and must fit on that filesystem.
- No competing DHCP server on configured direct interfaces.

The target firmware/kernel version, actual power-loss durability, runtime RSS
and reboot behavior still need to be measured on Luckfox hardware. Those items
remain open in `plans/project.md`.

## Configuration

See `config/dhxpro.example.yaml`. The schema defines storage sizing,
authoritative mode, one or more subnets and optional relay mappings. The
optional top-level `control_socket` key overrides the local management socket
path; it must be absolute and defaults to `/run/dhxpro.sock`. Unix socket
paths are limited to about 108 bytes, so keep any override short.

Each subnet has:

- a stable `id` (stored in record values and subnet metadata keys),
- an optional `interface` (omit for relay-only subnets),
- a CIDR, server identifier, inclusive dynamic range and exclusions,
- router, DNS and domain options,
- lease, offer-hold and decline-hold timings,
- `incremental` or `random` allocation.

Each relay mapping binds one `giaddr` to a relay-only subnet. Direct scopes
must not overlap; relay mappings must be usable host addresses inside their
target CIDR. A relay gateway is automatically excluded from the dynamic
pool and from fixed reservations. Relayed requests are accepted through their
configured `giaddr` mapping even when they arrive on an interface that has no
direct DHCP subnet; only non-relayed traffic is restricted to configured
direct interfaces. Duplicate subnet IDs, server identifiers, overlapping
CIDRs, ambiguous interface/scope mappings and invalid options are rejected
before startup.

Validate without touching the network or store:

```sh
dhxtool config-check
```

`dhxtool preflight` additionally probes io_uring, opens and replays the store, checks
storage capabilities and state integrity, verifies each direct interface and
confirms each server identifier is assigned to its interface. It exits
non-zero when not ready. Run it while the server is stopped because it takes
the exclusive store lock.

`dhxpro` runs the same readiness checks itself before opening the store for
service or binding port 67: configuration, io_uring loopback exchange,
exclusive store access/capabilities, state integrity, direct interfaces and
server identifiers. It then repeats the post-replay integrity check; cursor
initialization or reset only happens after that check passes. A failure is
fatal.

`dhxtool smoke-test` performs the persistent put/get/flush/reopen check and
the io_uring loopback exchange. It also takes the exclusive store lock, so run
it while the server is stopped. It is the recommended post-deployment test:

```sh
dhxtool preflight
dhxtool smoke-test
```

`dhxtool mac <address>` is a pure utility (no configuration or store needed):
it prints the address in colon-separated form and the reservation and lease
keys derived from it.

```sh
dhxtool mac AA-BB-CC-DD-EE-FF
```

## Running

```sh
sudo dhxpro --config /etc/dhxpro.yaml
```

`dhxpro` takes no commands. The former `dhxpro ... serve`, `preflight`,
`smoke-test`, `config-check` and `reservation` invocations are rejected with a
pointer to `dhxtool`.

Port 67 requires root or `CAP_NET_BIND_SERVICE`. The control socket is created
with mode `0600` after the DHCP socket is bound, so only the service account
can administer a running server. The server logs diagnostics to stderr and
exits non-zero on startup failure, including validation, readiness,
storage-lock, integrity, io_uring probe, bind and control-socket failures.
SIGINT/SIGTERM trigger a bounded cancellation and drain of pending ring
operations and stop the control thread.

### Luckfox / Buildroot deployment

1. Install the static binaries at `/usr/sbin/dhxpro` and `/usr/sbin/dhxtool`.
2. Install `config/dhxpro.example.yaml` as `/etc/dhxpro.yaml` and edit it.
3. Create the storage directory with permissions for the service account,
   for example `mkdir -p /var/lib/dhxpro && chmod 750 /var/lib/dhxpro`.
4. Install `packaging/init.d/S99dhxpro` as `/etc/init.d/S99dhxpro` and make it
   executable. It logs to `/var/log/dhxpro.log`, uses `/var/run/dhxpro.pid`
   and runs an explicit `dhxtool preflight` before starting `dhxpro` (which
   also runs its own readiness checks). If `/usr/sbin/dhxtool` is missing the
   explicit preflight is skipped with a note in the log; set `TOOL=` to use
   another path or `PREFLIGHT=0` to disable it.
5. Ensure the kernel exposes `io_uring` (`CONFIG_IO_URING=y`) and that no
   other DHCP server is active on the configured interfaces.
6. Run `dhxtool --config /etc/dhxpro.yaml preflight` and `smoke-test`, then
   start the service.

## Reservations

`dhxtool reservation` works both ways. When `dhxpro` is running it connects to
the control socket and the daemon applies the change through its single-writer
coordinator; no restart is needed. When the service is stopped, the tool opens
the store directly and takes the exclusive lock. `dhxtool status` shows the
running service's PID, storage health and state counts.

```sh
dhxtool reservation list
dhxtool reservation add \
    --mac aa:bb:cc:dd:ee:ff --subnet lan --ip 192.168.1.50 --hostname printer
dhxtool reservation update \
    --mac aabbccddeeff --subnet lan --ip 192.168.1.51
dhxtool reservation disable \
    --mac aabbccddeeff --subnet lan
dhxtool reservation enable \
    --mac aabbccddeeff --subnet lan
dhxtool reservation remove \
    --mac aabbccddeeff --subnet lan
dhxtool status
```

MAC input accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`,
`aabb.ccdd.eeff` or `aabbccddeeff`. Addresses must be usable hosts inside the
subnet CIDR and must not be the server identifier, a relay gateway, an
exclusion, another reservation or a live dynamic lease. Disabled reservations
remain stored but do not claim their address and are never allocated.

Reservation and lease listings stream records over Unix sockets using
io_uring. The client can cancel a stream, and `dhxtool` renders records
incrementally for online and offline backends. MAC columns and command
confirmations use lowercase colon-separated octets; storage keys and control
frames keep the compact 12-hex form.

|Layer / File(s)|Summary|
|:---|:---|
|**io_uring transport and requirements** <br> `src/uring.rs`, `src/net.rs`, `ARCHITECTURE.md`|Adds cancellable socket I/O with `RECV`, `SEND`, `TIMEOUT` and `ASYNC_CANCEL` support checks. Updates the architecture description of the streams and kernel requirements.|
|**Control protocol streaming** <br> `src/error.rs`, `src/control.rs`, `tests/cli.rs`|Adds server-side frame sending and callback-based client streams for reservations and leases. Reservation snapshots are sorted; lease pages stream in store key order without sorting. Handles cancellation, frame validation, remote errors and premature closure. Covers both record kinds with cancellation, multi-frame and multi-page tests.|
|**Incremental listing output** <br> `src/tool/reservation.rs`, `src/tool/lease.rs`, `src/tool/listing.rs`, `src/tool/format.rs`, `src/tool/main.rs`, `Cargo.toml`|Online and offline backends pass records to a shared incremental renderer. The CLI writes and flushes rows as they arrive, prints `no reservations` or `no leases` for an empty listing, and maps cancellation to exit code 130. Lease listing streams bounded pages without sorting. MAC columns and confirmation messages render as lowercase colon-separated octets while keys stay compact. The package version changes to `0.1.3`.|

### Sequence Diagram(s)

```mermaid
sequenceDiagram
  participant dhxtool
  participant ControlClient
  participant ControlSocketUring
  participant Daemon
  dhxtool->>ControlClient: Request reservation or lease stream
  ControlClient->>ControlSocketUring: Receive record frames
  Daemon->>ControlSocketUring: Send chunks and end marker
  ControlClient->>dhxtool: Deliver each complete record
```

## Leases

`dhxtool lease list` is read-only: leases are created, renewed, released and
expired by the DHCP state machine, never by the tool. The command uses the
running service's control socket when available and otherwise opens the store
with the same exclusive lock as the other offline commands. Both paths stream
records in bounded pages in store key order and render one row per subnet entry.

Leases are not sorted and the listing is not a point-in-time snapshot. Online,
the daemon fetches one page under the state lock, releases it, sends the page,
and then fetches the next page. The offline path performs the same bounded scan
while holding the store lock. This keeps time-to-first-row and peak memory low
even when the store contains many leases.

```sh
dhxtool lease list
```

The columns are MAC (lowercase colon-separated octets), subnet, IP, lease
state (`offered`, `active` or `declined`), the time at which that entry stops
blocking the address, hostname and last update time. State is shown exactly as
stored; the periodic maintenance scan removes entries once their offer, lease
or quarantine window expires.

The change adds bounded lease scans to storage and lease-list streaming to the control protocol. `dhxtool lease list` reads from the running service or directly from the store. Reservation and lease listings use shared incremental rendering and cancellation support.

|Layer / File(s)|Summary|
|:---|:---|
|**Bounded lease scans** <br> `src/storage/repo.rs`, `src/storage/coordinator.rs`, `src/storage/mod.rs`|The repository and coordinator expose paged lease scans in store-key order. The existing lease lookup and paged scans share record decoding and validation.|
|**Lease control stream** <br> `src/control.rs`|The control protocol adds lease-list request and response variants. The daemon serves lease pages, and the client adds buffered, callback-based, and cancellable lease-stream methods.|
|**Shared listing output** <br> `src/tool/listing.rs`, `src/tool/reservation.rs`, `src/admin.rs`|A shared renderer handles incremental output and cancellation. Reservation listing delegates rendering to it, and the admin listing function is renamed to `list_reservations`.|
|**Lease CLI and release updates** <br> `src/tool/lease.rs`, `src/tool/main.rs`, `tests/cli.rs`, `ARCHITECTURE.md`, `CHANGELOG.md`, `Cargo.toml`, `plans/project.md`|The CLI adds `lease list` with service and offline store paths. Tests cover its output and both paths. The package version, changelog, architecture documentation, and verification snapshot are updated.|

### Sequence Diagram(s)

```mermaid
sequenceDiagram
  participant LeaseCommand as lease::run
  participant Client as ControlClient
  participant Server as serve_lease_listing
  participant Coordinator as StateCoordinator
  participant Renderer as listing::render
  LeaseCommand->>Client: Request cancellable lease stream
  Client->>Server: Send ListLeases
  Server->>Coordinator: Fetch lease page
  Coordinator-->>Server: Return lease records
  Server-->>Client: Send lease chunks and stream end
  Client-->>LeaseCommand: Deliver lease records
  LeaseCommand->>Renderer: Render formatted rows
```

## Recovery and backup

- On startup, incomplete journal intents are replayed before DHCP is served.
- Expired offers, leases and declines are scanned every 10 seconds. Cleanup
  checks the lease generation before deleting an owner entry. If the address
  still has an enabled fixed reservation, cleanup restores that reservation as
  the permanent owner instead of deleting it.
- Storage health is checked on every mutation. A failure stops new offers and
  ACKs until replay recovery succeeds. A failed startup replay or an
  inconsistent post-replay state is fatal rather than a warning.
- Stop the service before copying the FeOxDB file and its `.lock`/journal
  state. A backup taken while the service is running is not guaranteed
  consistent. Restore the entire storage directory, not individual keys.
- The store file is preallocated to `file_size_mib`; size it for the expected
  reservation/lease count before deployment.

## Test status

Host validation currently covers 201 tests: 162 library unit tests (raw DHCP
wire validation, the in-tree DHCP codec, DHCP state machine, relay routing,
allocation, reservations, lease listing and paged streaming, quarantine
restoration, journal crash boundaries, replay, storage locking, configuration
validation, control framing, stale/live socket handling, control-server
reservation management and lease streaming, io_uring loopback/cancellation and
preflight), 25 unit tests inside the two binaries (argument parsing, the
service-only contract, reservation and lease listing formats, MAC formatting,
lock-contention messages, status rendering) and 14 black-box tests in
`tests/cli.rs` that run both executables against a temporary store (reservation
lifecycle across separate processes, online management through a control
server, offline and online lease listing, validation failures, lock contention,
stale-socket fallback, config-check, smoke-test, `status`, `mac`, help and
version output).
`cargo clippy --all-targets -- -D warnings` is clean.

The `validator/` package adds a pnpm-driven DHCPv4 end-to-end suite that boots
the real release binaries on an isolated veth/network namespace and exchanges
packets on UDP ports 67 and 68. It covers direct and relayed DORA, reservations,
authoritative NAKs, RELEASE, DECLINE quarantine, INFORM, renewal, option 82 and
restart persistence. No npm runtime dependencies are required.

```sh
cd validator
pnpm install
pnpm test
```

The runner builds `target/release/dhxpro` and `target/release/dhxtool` first
(the tool seeds reservations while the server is stopped) and enters its own
network namespace. It works without host root when unprivileged user namespaces are
enabled; otherwise run it as root. See `validator/README.md` for environment
overrides and current limitations.

The ARM cross-build and ABI check pass locally and the ELF is a static
`ELF32` ARM executable with no `INTERP` or `NEEDED` entries. Running on the
actual Luckfox kernel/filesystem, power-loss durability and measured target
RSS are still required before claiming production readiness. See `plans/project.md` for the
remaining target milestones.

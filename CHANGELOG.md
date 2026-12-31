# Changelog

All notable changes to quic are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `Conn.Config.max_packets_per_key` and `Driver.Options.max_packets_per_key`
  automatically rotate 1-RTT keys after the configured number of packets sealed
  or opened in one key generation. The default is 2^22 packets, half RFC 9001
  §6.6's AES-GCM confidentiality limit, and rotation waits for the current key
  phase's acknowledgment as RFC 9001 §6.2 requires. If that acknowledgment is
  still absent near the absolute AES-GCM ceiling, ordinary sending fails with
  `error.AeadLimit` while preserving the final permitted seal for
  `CONNECTION_CLOSE`.
- `Conn.Config.direct_recv` and `Driver.Options.direct_recv` accept an optional
  `Conn.DirectRecvHook` for borrowed in-order 1-RTT STREAM data. The callback
  returns the consumed prefix length. Direct consumption replenishes MAX_DATA
  and MAX_STREAM_DATA credit like a read. FIN frames and unconsumed suffixes
  use the ordinary buffered path.
- `Driver.Options.stop_sending_mapper` and `Conn.Config.stop_sending_mapper`
  select the application error code for the `RESET_STREAM` answering a peer's
  `STOP_SENDING` synchronously in Ready, Send, and Data Sent, before any
  transmit. The default remains copying the peer's code (RFC 9000 §3.5).
  A mapped code above `varint.max` fails with `error.Overflow` before the
  send half changes.
- `quic-tls.ServerProfile` and `Config.server.profiles` select opaque
  transport-parameter bytes and an optional verified-client-certificate policy
  after ClientHello ALPN selection and before the server flight.
  `handshake.Driver.ownTransportParameters` exposes the selected bytes, and
  `Conn` and `Driver` adopt their local receive-window and stream-count limits
  from them. The TLS dependency is pinned to the integration commit that
  provides the phase-safe setters; direct and transitive consumers must use the
  same TLS commit and crypto backend.
- `Driver.Event.handshake_done` and `Driver.receivedHandshakeDone` report a
  client's actual HANDSHAKE_DONE receipt after 1-RTT establishment.
  `Driver.peerTransportParameters` returns the validated parameters,
  `Driver.peerClose` preserves the peer's close code/application/frame type,
  `Driver.streamSendState` distinguishes FIN acknowledgment from reset
  acknowledgment, and `Driver.setPeerStreamLimit` expands peer stream credit
  after bootstrap.
- `Conn.Config.control_data_reserve` withholds a chosen number of connection
  MAX_DATA bytes from non-control streams while leaving them available to the
  selected control stream. `Conn.releaseControlDataReserve` releases the
  reserve without any MAX_DATA update.
- `quic-tls.Tls.peerCertificate` and `handshake.Driver.peerCertificate`
  expose the verified peer leaf DER from caller-owned retention storage.
  `Buffers.peer_certificate` opts out when null. `Fixed` retains only when
  `Limits.retain_peer_certificate` is set, adding `limits.chain + 16` bytes;
  the default adds no storage. Before connection, after an empty optional
  client Certificate, after PSK, and after failed verification, the result is null.
- `quic-tls.Tls.exportKeyingMaterial` and
  `handshake.Driver.exportKeyingMaterial` derive RFC 8446 §7.5 exporters into
  caller-owned output, including RFC 9266 `EXPORTER-Channel-Binding` with an
  empty context and 32 bytes. Before connection the error is
  `error.UnexpectedCall`; label and output limits stay named. Contexts of any
  length are hashed.
- `quic-io` now sends the `version_information` transport parameter
  (RFC 9368 §3, required by RFC 9369 §4 for version 2 endpoints) with the
  connection's version as both Chosen Version and the sole Available Version.
  The server takes the version from the client's first Initial, and
  `Endpoint.Connect.version` selects the client's version (default version 1).
- Bound the sender task's work per turn in `quic-io`: `Core.turn` and
  `flushDirect` stop after 64 datagrams and yield the reactor, so a large sent
  table or congestion window cannot let one fiber encrypt and send a
  multi-megabyte burst while receive and stream-copy tasks wait behind the
  socket mutex. `Core.turn` returns an already-due timeout when the budget
  stops a pass with work queued.
- Retransmit unacknowledged 1-RTT `STREAM` data on PTO expiration instead of
  sending an empty `PING` (RFC 9002 §6.2.4):
  - `SendStream.peekUnackedFrom` exposes the oldest unacknowledged in-flight
    byte run (or unacknowledged `FIN`) without advancing `sent` or consuming
    flow-control credit.
  - `Conn.writeStreamProbe` packs unacknowledged `STREAM` bytes (handling ring
    wrap and piggybacking owed 1-RTT ACKs) and tracks them in `sent_streams` so
    acknowledgment or loss updates the stream cleanly.
  - `Driver.pollProbePacket` prefers unsent/lost `STREAM` data or
    `Conn.writeStreamProbe` on 1-RTT PTO expiration, falling back to `PING`
    when no stream has unacknowledged data, eliminating an extra round trip on
    tail packet loss.
- `Tls.selectedSuite`, `Tls.clientServerName`, and `Tls.kexPolicyRejected`
  expose the negotiated cipher suite, the client's SNI host name on server
  handshakes, and key-exchange policy rejections on `quic-tls` without callers
  reaching into private engine fields.
- `Driver.Options.cid_prefix` and `cid_prefix_len` (up to
  `Driver.max_cid_prefix` = 4 bytes) put a caller-chosen prefix at the front of
  every spare connection ID the driver issues via `NEW_CONNECTION_ID`, so a
  router in front of many endpoints can pick the owner from a short header. The
  handshake's own connection ID (sequence 0) is unchanged.
- `Driver.Storage.events` is an optional caller-owned queue behind
  `Driver.pollEvent`. Leave it empty for the inline queue, which grows from 16
  to 64 events; pass a longer slice when a burst of stream events between polls
  would otherwise set `takeEventsOverflowed`.
- `Congestion.setMaxDatagramSize` and `Pacer.setMaxDatagramSize` follow a
  lowered datagram size after the connection starts.
- Opening a stream tracks a strict lower bound on the lowest free stream entry
  instead of rescanning occupied low indices from zero, while preserving
  lowest-index placement for pooled drivers.
- RFC 9000 §2.3 round-robin stream scheduling: `Driver` resumes each packet's
  stream scan after the last stream the previous packet served, so a backlogged
  low-ID stream no longer starves the others, and a busy connection stops
  scanning after the first few ready streams.
- RFC 9000 §18.2 `max_udp_payload_size` is honored: once the peer's transport
  parameters arrive, `Driver` never emits a datagram longer than the peer
  advertised (never below 1,200 bytes, never above `Storage.max_datagram`), and
  the congestion window and pacer re-size to it. `Driver.maxTransmit` and the
  `pollTransmit` buffer check still use `Storage.max_datagram`.
- Throughput and jumbo-MTU optimizations:
  - 16-byte-aligned 1-RTT STREAM payloads with exact STREAM frame header sizing
    (avoiding trailing partial AES-GCM blocks on both endpoints), in-place
    1-RTT stream sealing, zero-copy AEAD tags, and fused aarch64 `aese`/`aesmc`
    AES-128 header protection.
  - Initial and Handshake packets stay capped at 1,452 bytes so jumbo-configured
    endpoints interoperate cleanly with 1500-MTU peers.
  - `io/Core` uses a shared 65,507-byte GSO batch buffer on `Socket` (supporting
    both 44 standard segments and 7 jumbo 8952-byte segments per `sendmsg`).
  - `Pacer.initialBurst` scales jumbo datagrams (`> 1500` B) up to one 64 KiB
    GSO burst while keeping cold start bounded by `cwnd`, and `Pacer.burstCapFor`
    allows one 64 KiB GSO batch on fast LAN/VPC paths (`srtt < 2 ms`,
    `cwnd >= 4 * 64 KiB`) so standard-MTU flows do not spin on 10-packet pacing
    gaps.
  - `Driver.pollTransmitBatch` (with optional `Storage.stash`) provides shared
    sans-I/O GSO burst assembly (65,507-byte cap, equal segments plus shorter
    tail, `allow_gso = false` runtime fallback, and `hasImmediateTransmit`
    awareness).
  - `packet.destinationConnectionId`, `packet.isInitial`, and
    `packet.initialDestinationConnectionId` expose shared unprotected wire
    routing helpers.
  - `Defaults` centralizes throughput-grade sizing and transport constants
    (standard/jumbo datagrams, 4 MiB stream rings, 256 KiB / 2 MiB / 16 MiB
    flow-control windows, split 64/4096 sent caps, 8 MiB UDP socket buffers).
  - Optional RFC 8899 DPLPMTUD (`Driver.Options.enable_pmtud`) probes 4,096 B
    then 8,952 B with non-in-flight padded `PING` frames, promotes on ACK,
    ignores probe loss for congestion control, and reverts to 1,452 B after
    three consecutive 1-RTT PTOs.
  - `RangePool.capacity` rises from 256 to 1024 and `Conn.Datagram.next` drops
    unbookable 1-RTT out-of-order packets instead of closing the connection on
    `error.TooManyGaps`.
  - Hardening and RFC compliance fixes across stream scheduling, flow control,
    DPLPMTUD, recovery, and UDP offload:
    - `quic-tls` (`Config.client.key_log`) and `io.Endpoint.Connect.key_log`
      expose `tls.traffic_secrets.KeyLog` to export QUIC handshake and 1-RTT
      traffic secrets in NSS `SSLKEYLOGFILE` format without coupling the TLS
      seam to filesystem I/O.
    - Directional AEAD contexts and clean key teardown: `protection.SendKeys`
      and `protection.ReceiveKeys` wrap `crypto.aead.EncryptContext` and
      `DecryptContext` (halving OpenSSL `EVP_CIPHER_CTX` allocations per
      epoch), and `Conn.Space.discard`, key updates, Retry rekeys,
      `Conn.Opening.authenticate`, `Conn.deinit`, and `Driver.reset`/`deinit`
      explicitly deinit AEAD contexts instead of zeroing live handles.
    - `Conn.refuseInitial(datagram, code, out)` builds a stateless Initial
      `CONNECTION_CLOSE` packet (RFC 9000 §10.2.2) so servers draining or at
      connection capacity can reject client Initials immediately instead of
      dropping them silently.
    - Connection flow control charges only new STREAM payload bytes (never
      frame headers, zero-length FINs, or retransmissions); credit-blocked
      new-data offers no longer wedge retransmissions or FINs behind them in
      `Conn.writeStreams` or `Driver.pollStreamPacket`/`pollAppStreamProbe`,
      and `pollStreamPacket` ranks retransmissions ahead of new data with
      aging (`interactive_aging_limit = 8`) so saturated interactive traffic
      cannot starve bulk streams.
    - `Driver.onPathMtu(path_payload_limit)` reacts to kernel-reported `IP_MTU`
      limits on connected sockets without mis-shrinking 1,452 B on probe
      `EMSGSIZE`; DPLPMTUD tracks distinct RTT loss epochs of oversized packets
      on mixed traffic (reset only on oversized ACKs, so a single GSO burst
      drop cannot false-revert), runs `popOversized` on blackhole revert,
      resets on peer address change, adds a 600 s RFC 8899 raise timer, emits
      probes solo in `pollTransmitBatch`, includes peer `max_ack_delay` in
      probe deadlines, and promotes on ACK of any oversized packet.
    - `Conn.Datagram.next` preserves earlier ACK and stream events when a later
      1-RTT STREAM frame hits `error.TooManyGaps` without acknowledging the
      packet; `Recovery.Space.noteLost` ignores non-in-flight probes for
      persistent congestion; `AckRanges` drops its O(sent * ranges) fallback
      past 256 ranges; and `quic.udp` adds `IPV6_PKTINFO` encode/decode.
  - Dynamic caller-owned stream ring resizing: `SendStream.resize` and
    `ReceiveStream.resize` re-index live ring bytes into a caller-supplied
    replacement buffer (enforcing RFC 9000 §4.1 on receive rings), exposed
    through `Driver.resizeSendStream`, `Driver.resizeRecvStream`,
    `Driver.streamRecvAtCeiling`, `Driver.streamSendCap`, and
    `Driver.streamRecvCap`. `Defaults.initial_stream_ring_size` (64 KiB) and
    `Defaults.initial_stream_window` (64 KiB) let streams start small and scale
    up to `Defaults.stream_ring_size` (4 MiB) only when BDP-bound under budget.
  - `Driver.setStreamPriority` adds RFC 9218 stream urgencies (0..7, default 3)
    and `Driver.pollStreamPacket` schedules the highest-priority tier first;
    within the same priority, interactive streams with at most one datagram
    unacked automatically preempt bulk streams so small queries do not queue
    behind bulk transfers.
  - `Driver.onPathMtuExceeded` handles local `EMSGSIZE` on promoted datagrams
    (reverting `effective_max_datagram` to 1,452 B and immediately popping and
    re-queueing oversized in-flight 1-RTT packets via
    `Recovery.Space.popOversized` in 0 RTTs without reducing `cwnd`) and on
    DPLPMTUD probes (stopping further probing while keeping the validated size).
  - `quic.udp` provides pure-bytes Linux `UDP_SEGMENT` / `UDP_GRO` /
    `IP_PKTINFO` control-message codecs (`putSegment`, `putPktInfo`, `putCmsg`,
    `parseCmsgs`) and a GRO datagram `segments` iterator, shared by `quic-io`
    and direct `Driver` consumers; `io.Endpoint.Listen` and
    `io.Endpoint.Connect` also expose `enable_pmtud`.
  - Zero-copy TX and RX fast paths: `Conn.writeStreams` seals single-frame
    1-RTT STREAM packets (full packets and complete single-offer packets)
    directly from `SendStream.buffer` via `crypto` `aead.encrypt2` without
    copying the payload into the packet buffer; `ReceiveStream.peekContiguous`/
    `advanceRead` + `Driver.peekStream`/`advanceStream` borrow contiguous
    receive-ring slices directly; and `SendStream.writableContiguous`/
    `commitWrite` + `Driver.writableStream`/`commitStream` expose contiguous
    send-ring slices so callers can `recv` straight into the send ring.
- Scale WAN congestion-avoidance pacing micro-bursts with `cwnd / 2` up to 32
  datagrams: `Pacer.min_burst_packets` rises from 8 to 32, `Pacer.refillTarget`
  rounds `cwnd / 2` up to whole datagrams (capped by `min_burst_packets * mds`
  and `cwnd`), and `Pacer.refillWithGain` allows tokens to accumulate up to the
  WAN burst target while keeping initial, slow-start, LAN (`< 2 ms`), and fast
  lossless links at the 10-packet initial burst ceiling and single-packet
  refill.
- Coalesced lost-packet range history and stacked congestion undo for large or
  back-to-back spurious loss waves:
  - `Recovery` tracks up to 64 coalesced `LostRange` intervals tagged by
    congestion `episode_id` instead of 128 per-packet slots (reducing
    `Recovery` memory by 512 B while tracking arbitrarily large >128-packet
    false-loss waves and splitting cleanly when any single packet is genuinely
    lost). `tagLostEpisode` coalesces single-packet loss-timer ticks across
    calls inside the same recovery episode, `detectSpuriousLosses` floors
    history pruning at `initial_rtt` (333 ms) and `4 * reordering_delay_floor`
    so transiently collapsed short-RTT samples do not prune ranges before
    normal-path packets arrive, and `reordering_delay_floor` latches on any
    confirmed spurious loss while keeping the use-time
    `ptoBase() + max_ack_delay` cap (`loss_time <= PTO`).
  - `Congestion` keeps a 5-deep `undo_stack` keyed by `episode_id` so
    back-to-back spurious loss episodes within one RTT cascade-pop cleanly back
    to the pre-cutback window and slow-start state once all episodes clear,
    while any real loss blocks unwinding past it; `Driver` guards handshake
    spurious-loss resolution with `max(min_rtt, smoothed_rtt)`.
- Raise WAN micro-burst pacing floor to 8 datagrams and retain an absolute
  reordering-delay floor on confirmed spurious losses: `Pacer.min_burst_packets`
  increases from 4 to 8 (still capped by `cwnd / 4` and `burstCap`, gated to
  WAN congestion avoidance with `srtt >= 2 ms` and `>= 100 us/pkt`), and
  `Recovery` records `reordering_delay_floor` (bounded by `ptoBase()`) when
  confirmed spurious losses exceed the current time threshold so short-RTT
  reordered spikes cannot shrink `lossDelay` below observed reordering delay.
- RFC 9000 §13.2.4 ACK range pruning and receive-path cleanup: `Conn` records
  recently sent 1-RTT packets carrying ACK frames and prunes acknowledged
  `Space.ranges` entries once the peer confirms receipt (deferring pruning
  across `last_gap_fill_tx_pn` and still recording late reordered arrivals so
  previously missing packets are always acknowledged for spurious-loss
  detection), preventing stale gap accumulation from bloating ACK frames and
  keeping `range_count` small across long-lived lossy connections;
  `Core.syncCidRoutes` gates alias-route syncing on `Driver.local_cids_gen`
  instead of re-hashing on every packet; and `Driver.pollOnePacket` evaluates
  `Pacer.nextSendAtWithGain` only when congestion-controlled work is pending.
- WAN micro-burst send pacing and adaptive bulk ACK thresholds:
  - `Pacer` accumulates 4-datagram micro-bursts (`min_burst_packets = 4`,
    capped at `cwnd / 4`) once a burst drains on WAN congestion-avoidance paths
    with `srtt >= 2 ms` and per-packet interval `>= 100 us`, preserving GSO and
    receiver `recvmmsg` batching under loss-shrunk windows while keeping LAN,
    slow-start, and fast lossless links at single-packet refill.
  - `Driver.effectiveAckThreshold` keeps `ack_eliciting_threshold` (2) during
    startup and after idle gaps, stepping to 4 (at 32 continuous 1-RTT packets,
    matching `Pacer.min_burst_packets`) during sustained bulk receives while
    `max_ack_delay` and isolated forward-gap immediate ACKs still bound loss
    and tail latency.
- Loss-path packet and CPU efficiency: `Driver.streamPayloadCap` requires a
  full datagram of congestion-window headroom for `STREAM` frames while bytes
  are in flight (suppressing sub-MSS runt cascades under congestion avoidance);
  `Conn` tracks `inflight_max_stream_data`, `sent_stream_count`, and
  `sent_stream_overflow` to skip per-packet stream-table and `sent_streams`
  linear scans on ACK and loss; and `SendStream.onAck` subtracts out-of-order
  acknowledged ranges from `lost`.
- Heavy-jitter ACK range tracking and O(log R) ACK matching:
  - Raised `Conn.range_capacity` from 32 to 256 with in-place binary-search
    `Space.record` and budget-bounded `ACK` encoding (dropping oldest ranges
    only when `max_payload` is exceeded, RFC 9000 §13.2.4) so large reordered
    bursts no longer evict received packet numbers from ACK frames and trigger
    spurious time-threshold retransmissions.
  - Decoded multi-range ACK frames once per `Recovery.Space.onAckReceived` into
    an `AckRanges` table with binary search instead of re-parsing varints per
    in-flight packet.
  - Honored `Driver.ack_eliciting_threshold` on out-of-order 1-RTT arrivals
    instead of forcing a standalone ACK on every single reordered packet.
- Shared per-connection `RangePool` for out-of-order stream byte ranges:
  `ReceiveStream` and `SendStream` drop inline `pending_capacity` from 256 down
  to 8 (128 B per stream) and spill into a single shared 256-node `RangePool`
  (4.5 KiB) on `Conn`, keeping up to 264 simultaneous out-of-order gaps for
  heavy jitter bursts while reclaiming per-stream memory on idle multiplexed
  connections.
- Optional sans-I/O QUIC keepalive `PING` timer in `Driver`, `io/Core`, and
  `io.Endpoint`: `keep_alive_ms` (default `0`, disabled) arms a 1-RTT `PING`
  deadline in `Driver.nextDeadline` / `Driver.advance` / `Driver.pollTransmit`
  while established and idle, capped to half the negotiated `max_idle_timeout`.
  Suppressed while ack-eliciting packets are in flight or a `PING` is already
  owed (preventing `PING` storms) and cleared on incoming peer traffic, while
  still allowing blackholed connections to close at `max_idle_timeout`.
- RFC 9438 CUBIC congestion control in `Congestion` and `Driver`:
  `Congestion.initCubic` / `Congestion.initWith` adds CUBIC (`beta = 0.7`,
  `C = 0.4`, fast convergence, Reno-friendly `W_est` lower bound, idle-pause
  epoch shifting per §5.8, and spurious-loss undo), while `Congestion.init`
  keeps RFC 9002 §7 NewReno. `Driver.Options.congestion` defaults to `.cubic`
  so bulk transfers recover faster under real packet loss.
- Spurious-loss detection, adaptive reordering thresholds, and early-Handshake
  datagram buffering: `Recovery` retains recently declared-lost packets to
  detect spurious losses on late ACKs, disables packet-threshold loss detection
  on 1-RTT traffic once reordering is observed (RFC 9002 §6.1.1), and relaxes
  the time threshold up to 3x RTT; `Congestion` saves cutback state in
  `onPacketsLostCounted` and restores the pre-cutback window and slow-start
  state via `onSpuriousLoss` once every packet in the episode is confirmed
  spurious; `Driver` buffers up to 4 early Handshake datagrams arriving before
  Handshake keys install (RFC 9000 §12.2) and replays them once Initial
  installs Handshake keys; and `ReceiveStream.pending_capacity` and
  `SendStream.pending_capacity` are raised from 32 to 256 so large bulk bursts
  under jitter do not fail with `TooManyGaps` or `NoSpace`.
- RFC 9000 §5.1.1 & §5.1.2 spare `NEW_CONNECTION_ID` issuance and
  `RETIRE_CONNECTION_ID` rotation in `Conn`, `quic.Driver`, and `quic-io`:
  after handshake confirmation, `Driver` issues spare local connection IDs
  (matching `source_connection_id.len`, with keyed stateless reset tokens) up
  to `min(peer.active_connection_id_limit, Driver.max_local_cids)` (skipping
  zero-length CIDs), tracks them for exact loss retransmission (§13.3), and
  replenishes retired slots upon `RETIRE_CONNECTION_ID` so peers validating
  migrated or NAT-rebound paths (§9.5) always have an unused destination CID.
  `Conn.noteIssuedConnectionId` extends `RETIRE_CONNECTION_ID` sequence-number
  validation (§19.16), and `Socket`/`Core` register and clean up alias CID
  routes so incoming short-header packets on any active local CID reach the
  connection.
- RFC 9000 §8.2 & §9.3 passive NAT rebinding and path validation in
  `quic.Driver` and `quic-io`: both clients and servers answer incoming
  `PATH_CHALLENGE` frames with padded `PATH_RESPONSE` frames on the challenge
  path (§8.2.2); confirmed servers accept authenticated 1-RTT non-probing
  packets from a new source address with the highest packet number seen,
  migrate the active peer address while retaining cwnd/RTT for same-IP port
  rebinding and resetting congestion state on IP change (§9.3.3), enforce a
  3x anti-amplification budget on the unvalidated path (§9.3.1), send padded
  `PATH_CHALLENGE` probes with `3 * PTO` abandonment fallback to the previous
  validated address (§8.2.4), and silently drop unauthenticated foreign
  datagrams. `Socket` and `Core` forward foreign datagrams on established
  server connections to `Driver` and transmit alternate-path responses to
  `Transmit.dest`.
- Faster initial receive-window autotune ramp and `MAX_DATA` coalescing:
  `Conn.onStreamFrame` seeds the first autotune epoch via
  `ReceiveStream.noteDataReceived` and `FlowControl.noteDataReceived` when
  bytes first arrive so rapid consumption of the initial window doubles on the
  first `MAX_STREAM_DATA` update instead of spending an extra RTT at the
  initial ceiling; and `Conn.flowControlOwed` passes growing streams' 1.5x
  lower bound through `FlowControl.nextLimitTunedWithFloor` so `MAX_DATA`
  coalesces into the same packet as `MAX_STREAM_DATA`.
- Coalesced handshake/1-RTT key availability and closed-stream connection flow
  control accounting: `quic-tls` composes Client Finished and derives client
  1-RTT application secrets immediately upon verifying Server Finished during
  `feed` (RFC 9001 §4.1.1 / RFC 9000 §12.2), so a 1-RTT packet coalesced behind
  the server's Handshake Finished in the same datagram opens instead of being
  dropped as unreadable; and `Conn.closeStream` preserves closed streams'
  retired receive bytes so connection-level `MAX_DATA` credit stays monotonic
  across sequential streams (§4.2).
- Handshake PTO arbitration and RTT sampling under datagram reordering
  (RFC 9002 §5.1, §6.2.1, §6.2.2.1, Appendix A.8):
  `Conn.peerCompletedAddressValidation()` supplies RFC 9002's address-validation
  verdict to recovery options separately from RFC 9000 §8.1's server
  anti-amplification flag, `RecoveryDriver` restricts normal PTO to spaces with
  ack-eliciting packets in flight, skips Application Data until
  `handshake_confirmed`, adds `max_ack_delay` to confirmed Application Data
  PTOs, and anchors client anti-deadlock PTO on the latest send time across
  spaces using `Recovery.Options.has_handshake_keys`; `Recovery.Space` falls
  back to the newest newly acknowledged tracked packet's send time when
  `ack.largest` advances onto an untracked packet; and `Driver` clears stale
  probes on absent spaces.
- RFC 9002 §7.7 send pacing (`quic.Pacer`) wired into `quic.Driver`: smooths
  congestion-controlled packet transmission into bounded bursts (at most
  `max_burst_packets = 10` datagrams, capped at the initial-window ceiling)
  spaced at `1.25 * cwnd / max(smoothed_rtt, granularity)`. `Driver` owns
  `pacer: Pacer`, refills tokens on `advance()` and `feed()`, exposes pending
  pacing deadlines through `nextDeadline()` only when congestion-controlled
  work is owed, gates `hasImmediateTransmit()` so event loops do not busy-spin,
  and exempts standalone ACKs, `CONNECTION_CLOSE`, and PTO probes (§6.2.4, §7.7).
- Larger bounded out-of-order range tables and coalesce-before-reject merging
  for bulk bursts under loss: `ReceiveStream.pending_capacity`,
  `SendStream.pending_capacity`, `SendStream.lost_capacity`, and
  `Conn.range_capacity` rise from 8 to 32 disjoint runs (+1,152 B per stream
  slot, +1,152 B per connection), and `ReceiveStream.onData` /
  `SendStream.onAck` / `SendStream.onLost` coalesce abutting, duplicate, and
  bridging ranges before checking capacity while keeping `ReceiveStream`
  unchanged on `error.TooManyGaps`.
- RFC 9002 §7 NewReno congestion control wired into `quic.Driver`: `Driver`
  owns a `Congestion` controller sized to `max_datagram`, exposes
  `congestionPayloadCap()`, gates congestion-controlled transmits and
  `hasImmediateTransmit()` on the congestion window while exempting standalone
  ACKs, `CONNECTION_CLOSE`, and PTO probes (§6.2.4, §7.1), accounts for
  acknowledged, lost, and persistent-congestion events across all three packet
  number spaces (§7.3, §7.6), and subtracts in-flight bytes when Initial or
  Handshake spaces are discarded or rekeyed on Retry (§6.4).
- Receive-window autotuning: `Conn.Config.receive_window_max` bounds the
  connection window, `Driver.Buffers.recv_limit` sets a stream's initial window
  while `recv.len` is its autotune ceiling, `FlowControl` and `ReceiveStream`
  send MAX frames after a quarter of the window is consumed, double the
  window when an organic raise lands within two smoothed RTTs, and keep the
  connection window at least 1.5 times a growing stream window. `Conn.flowControlOwed`
  takes the current time so `writeFlowControl` commits the raised window only
  after sealing the frame.
- `quic.Driver`: runtime-neutral single-connection QUIC driver over `Conn` and
  `RecoveryDriver`, with no `std.Io`, socket, mutex, clock, or allocator
  dependency. Callers feed datagrams with optional source addresses (`feed`),
  advance timers using caller-supplied monotonic timestamps (`advance`), poll
  at most one outgoing datagram per call into a caller buffer with upfront
  capacity validation (`pollTransmit` / `maxTransmit`), query the next absolute
  deadline (`nextDeadline`), open and operate streams without blocking
  (`tryOpenStream`, `acceptStream`, `readStream`, `writeStream`), and drain
  connection and stream events (`pollEvent`). Local closes and protocol errors
  transition to `Phase.closing` so `CONNECTION_CLOSE` is emitted by the next
  `pollTransmit`. `quic-io`'s `Core` now delegates protocol state, recovery,
  delayed ACKs, and stream bookkeeping to `quic.Driver`.
- `quic-tls` binds caller-owned leaf public-key storage
  (`Buffers.leaf_key`, `Fixed.leaf_key`, sized to
  `handshake_core.leaf_key_storage_len`) for `baskingspot/tls` certificate
  verification and adopts the borrowed `server_hello.KeyShare` API, cutting
  `Endpoint(Sizing(.{}))` from 132,720 to 64,736 bytes on native.
- RFC 9001 §6 1-RTT key updates: `protection.updateSecret`,
  `protection.updateKeys`, `protection.unprotectHeader`, and
  `protection.decryptPayload` derive next-generation keys using the version's
  `ku_label` (`quic ku` / `quicv2 ku`) without changing header protection keys;
  `Conn` responds to peer-initiated `KeyPhase` flips, retains previous receive
  keys for reordered packets (§6.5), rejects unconfirmed key updates with
  `error.KeyUpdate` (`KEY_UPDATE_ERROR`, `0x0e`) only after AEAD
  authentication (§6.2, §6.3), and exposes `Conn.initiateKeyUpdate()`.
- 1-RTT ACK piggybacking and RFC 9000 §13.2.2 delayed acknowledgments:
  outgoing 1-RTT stream and flow-control packets carry owed ACK frames with
  encoded §19.3 ACK delay when room allows, and confirmed 1-RTT connections in
  `quic-io` defer standalone ACKs until a second ack-eliciting packet, an
  out-of-order arrival, or `max_ack_delay` expires. Direct stream-write
  flushing, deadline-tracked send-task wakeups, wake-after-unlock receive
  broadcasts, open-stream table iteration, two-slice `ReceiveStream` ring
  copies, non-ack-eliciting range recording (§13.2.1), and skipping redundant
  post-confirmation Handshake key derivation (§4.9.2) remove hot-path CPU and
  wakeup overhead on small request/response traffic. Client connections also
  transition to established right after `writeHandshake` installs 1-RTT keys
  (RFC 9001 §4.1.1) instead of waiting for `HANDSHAKE_DONE`, and
  `SizingLimits.datagram` defaults to 1280 bytes (RFC 9000 §14.1).
- RFC 10024 hybrid post-quantum key-exchange support in `quic-tls` and
  `quic-io`: `HybridPolicy` and `NamedGroup` exports; `Config.client` and
  `Endpoint.Connect` add `hybrid`, `advertised_groups`, and `key_share_groups`;
  `Config.server` and `Endpoint.Listen` add `hybrid_groups` and
  `classical_groups`; `Tls.negotiatedGroup()` and
  `Connection.negotiatedGroup()` report the selected group; and `quic-tls`
  exports `validateServerGroups` for listen-time policy checks. The server
  driver delegates ServerHello key selection and encapsulation to
  `tls.handshake_core.Server.provideClientHello` and `sendServerHello`, raises
  the ServerHello buffer from 187 to 1,755 bytes for hybrid KEM shares, and
  maps TLS engine errors through `tls.alert.alertForError` so group-policy
  rejections emit `CRYPTO_ERROR(handshake_failure)`.
- RFC 9368's `version_information` transport parameter (0x11): a Chosen Version
  and a list of Available Versions, encoded and validated for both roles, and
  checked when the handshake hands over the peer's parameters. `Conn` closes a
  mismatch with `error.VersionNegotiation`, and
  `error_code.Transport.version_negotiation_error` names the 0x11 close code
  instead of leaving it an unnamed value. A Version Negotiation packet is
  answered with `.negotiate`, the version the client would use for a new
  attempt, searched in the order its own `version_information` lists;
  `connection_setup.VersionNegotiation.choose` gives the server's half of that
  choice from the client's list. This is RFC 9368's incompatible negotiation
  (§2.1): compatible negotiation, which changes versions inside one connection
  (§2.3), is not implemented. `Storage.config` advertises the one version the
  connection speaks unless the caller supplies its own list; listing one
  version is how §2.3 disables a switch this machine does not make.
- `Conn.Config.version_negotiated` says a client attempt follows a Version
  Negotiation packet, which is when §4 turns a missing `version_information`
  and an empty Available Versions list into connection errors. `quic-io` still
  starts every client attempt in version 1, sends no `version_information` of
  its own, and ends an attempt on a Version Negotiation packet; a caller
  driving `Conn` reads `.negotiate` and starts a new connection with that
  `Config.version`.
- QUIC version 2 (RFC 9369): `packet.Version.v2` is `0x6b3343cf`, with its own
  Initial salt, its own HKDF labels, its own Retry integrity key and nonce, and
  its own long-header type bits, all selected by version in the new `version`
  module. `Conn.Config.version` says which version a connection speaks,
  `Conn.Opening` carries the one the client's first Initial named, and the
  default is version 1, whose bytes are unchanged. A server built from
  `Conn.Opening` therefore answers a version 2 first flight in version 2;
  `quic-io` clients still start in version 1.
- `protection.initialSecrets`, `protection.deriveKeys`, and
  `connection_setup.Retry.integrityTag` take the `Version` they are for, and
  `Retry.validate` takes the Retry's version. The version 1 constants moved from
  `protection.initial_salt` and `connection_setup.Retry.key`/`nonce` into
  `version.version_1`.

- `quic-io` handles the two datagrams that answer a connection attempt rather
  than join it. A Retry (§17.2.5) rekeys the Initial space and sends the
  ClientHello again under the token and the new name; a Version Negotiation
  packet (§6.2) is ignored once any packet has been processed or when it lists
  the version this client offered, and otherwise ends the attempt with
  `error.VersionNegotiation` and nothing on the wire.
- `frame.Frame.datagram` carries RFC 9221 DATAGRAM frames (types 0x30 and
  0x31), and `TransportParameters.max_datagram_frame_size` (0x20) advertises the
  largest one this endpoint will receive. A DATAGRAM arriving in any space but
  the application space, or larger than the value this endpoint sent, now closes
  the connection with `error.ProtocolViolation` from `Conn.feed`, and an
  endpoint that never sent `0x20` refuses every one of them.
- `grease_quic_bit` (RFC 9287 §3) is encoded and decoded as transport
  parameter `0x2ab2`. It is sent empty, a non-empty value is
  `TRANSPORT_PARAMETER_ERROR`, and advertising it makes the machine accept
  packets whose QUIC bit is clear: `packet.parse`, `parseInvariant`,
  `parseLong`, and `parseShort` do not check the fixed bit (0x40), because
  whether a peer may clear it is connection state, and `Conn` refuses a clear
  one with `Conn.Error.FixedBitZero` on all three receive paths that can carry
  it — `Conn.feed` through `locate`, `Opening.fromDatagram` for a server's
  first Initial, which takes the advertisement as an argument, and
  `Conn.onRetry`, which answers `Outcome.ignored`. A connection that did not
  advertise discards every one of them.
- `Config.grease_outbound` clears the QUIC bit (0x40) on this endpoint's own
  packets once the peer's parameters arrive and say it advertised
  `grease_quic_bit` (RFC 9287 §3.1). `quic-io` draws the deciding coin per
  connection from `io.random`, so a middlebox cannot learn that the bit is
  always set. Packets sent before the peer's parameters, including a client's
  first flight, keep the bit set. A preseeded `Config.peer` cannot be combined
  with it: those limits carry no provenance, so `init` refuses the pair rather
  than grease a first flight RFC 9287 §3.1 requires a NEW_TOKEN for.
- `quic-io` routes each datagram by its destination connection ID, through
  `stdx.bounded_array_hash_map` keyed with a seeded rapidhash. `Socket.register`
  and `Socket.unregister` keep the table in step with live connections, and
  `Socket.route` answers deliver, accept, drop, or stop. The seed is per
  endpoint so a client cannot be steered into a probe cluster by a peer that
  chooses its connection IDs. `quic-io` now depends on `baskingspot/stdx`.

- `SizingLimits.connections` runs that many connections on one endpoint. Loss
  recovery, TLS drivers, handshake flights, crypto, connection IDs, parameters,
  records, and stream tables are per connection. `listen` starts the socket
  loop immediately, and `accept` returns established connections oldest first,
  taking one only from a first datagram whose packet opens under the Initial
  keys: one that does not (a bad tag, a Length past the datagram) is dropped
  with the endpoint still listening and no peer set, so the next datagram,
  from anyone, is a first attempt. That is not address validation — the
  Initial keys are derived from a public connection ID, so a forger who
  computes them still takes the connection until Retry lands. Closed cores are
  reusable, and old handles cannot act on a later connection. Values above
  `Socket.max_connections` return `error.TooManyConnections`.
- `quic-io` streams are pooled, and the endpoint's `listen(allocator, config)`
  and `connect(allocator, config)` take a `mem.Allocator`, with
  `error.OutOfMemory` as their one failure. The stream table (736 bytes per
  `streams`) is allocated in `listen` or `connect`, and each stream's buffers
  are a `Sizing.StreamSlot` (8,192 bytes by default) from a
  `std.heap.MemoryPool`, taken while the stream lives and returned to the pool,
  not the allocator, when it is freed. `SizingLimits.preheat` (default 0) fills
  the pool up front, and `SizingLimits.peer_initial` (default 1) is the
  `initial_max_streams_bidi` advertised when the parameters name no stream
  count, where `streams` used to be the answer. Each `acceptStream` grants the
  peer one more stream once a slot backs it, and grants nothing if the pool
  cannot grow, so nothing a peer sends makes an endpoint allocate;
  `Connection.openStream` can return `error.OutOfMemory`, and the connection
  goes on.
- `quic-io`'s handshake and CRYPTO buffers: the TLS flights (`quic-tls`'s
  `Flight`: what the driver composes, the peer's Initial and Handshake
  reassembly, the ServerHello) and a server's certificate chain are allocated
  from that allocator and freed at `deinit`, the chain taking exactly the DER
  bytes it decodes to, and one longer than `SizingLimits.tls.chain` is still
  `error.NoSpace` from `listen`. `SizingLimits.crypto` sizes the Initial and
  Handshake CRYPTO buffers only: the application level receives into
  `SizingLimits.tls.post_handshake` bytes, so a post-handshake message longer
  than that ends the connection with `error.NoSpace` (as it already did in the
  driver), and it sends nothing, so a CRYPTO message queued there (tls's answer
  to a KeyUpdate, which QUIC forbids) is `error.NoSpace` before any of it is
  framed. `Sizing(.{})` is 44,192 bytes: 104,648 while every stream's buffers
  were inline, 68,936 once the stream table and those buffers came from a
  `MemoryPool`, 61,256 once the application-level CRYPTO buffers followed what
  their level carries, and 44,192 once the TLS flights and the certificate
  chain moved onto the allocator. `Sizing.fixed_buffer_bytes` is gone: a
  `FixedBufferAllocator` over memory aligned to `allocation_alignment` takes
  exactly `listenBytes(chain)` or `connect_bytes`, or `allocation_bytes` when
  the certificate is only known at run time, and one byte less is
  `error.OutOfMemory`. A `FixedBufferAllocator` with enough `preheat` is a
  heap-free endpoint through the same API; the hq examples run that way.
- `quic_io.Stream.reset(code)` and `Stream.stopSending(code)` put an
  application error code on RESET_STREAM (§19.4) and STOP_SENDING (§19.5), so
  a protocol above QUIC can send its own code, such as HTTP/3's
  H3_MESSAGE_ERROR or H3_REQUEST_CANCELLED. `shutdown` and `close` still send
  code 0. The first stop-sending code wins, so a handler's `defer close` does
  not rewrite it.
- `SendStream` reuses send-ring storage after the peer acknowledges a
  contiguous prefix. `quic_io.Stream.write` waits while the ring is full, so
  one stream can carry more than `SizingLimits.stream_ring` over its life.
  `quic_io.Stream.tryWrite` returns `error.NoSpace` instead of waiting.
  `quic_io.Stream.waitWrite` waits for space or a terminal stream state.
- `quic_io.Stream.id` exposes the QUIC stream id. A protocol above QUIC
  (HTTP/3) keys its streams by that number. The machine already had it; the
  I/O handle did not.
- `quic-tls` and `quic-io` are registered before the consumer early return, so
  a package can import `quic-io` from the quic dependency. `-Dno-tls` still
  exports only `quic`.
- `quic.Storage(limits)`, the machine layer's twin of `quic-io`'s `Sizing`:
  every buffer a `Conn` points into, sized at compile time from
  `quic.StorageLimits` (streams, stream_ring, sent_packets, crypto, datagram),
  with no allocator. `config(.{ .role, .connection_id, .tls, .parameters })`
  returns a complete `Conn.Config`, transport parameters encoded with the
  windows the limits decide and the machine's `grease_quic_bit` flag set from
  the same `TransportParameters` it encodes; `opening(datagram)` reads a
  server's identity into it, taking the `grease_quic_bit` advertisement as an
  argument, and `recoveryDriver()` times its loss state.
  `Conn.ownParametersAgree` asserts the flag and the encoding agree, so a
  caller that advertises without accepting panics at `installSpaces` instead
  of closing a peer that greased correctly. It must not move once `config` is
  called.
- `Conn.allowStreams(direction, count)`: the caller grants the peer more
  streams (§4.6) beyond the credit `Conn.closeStream` gives back. The raise is
  owed as MAX_STREAMS and owed again if the packet carrying it is lost (§13.3).
  Grant only what free `Config.streams` entries with buffers already back: a
  peer's first frame on a new stream writes into the lowest free entry's
  buffers at once, and above 2^60 it is `error.StreamCountTooLarge`.
- Loss is repaired for more than CRYPTO (RFC 9000 §13.3). When a 1-RTT packet
  is declared lost, its STREAM data goes again from the stream's own send
  buffer at the same offsets (the next `Conn.writeStreams` sends it before new
  bytes, and it spends no new connection credit), and a lost HANDSHAKE_DONE,
  MAX_DATA, MAX_STREAM_DATA, or MAX_STREAMS is owed again with its current
  value until a copy is acknowledged. ACK, PING, and PADDING are never resent,
  and a space whose keys are gone resends nothing. What a caller does:
  `Conn.Loss` requires a `sent_streams` table of `Conn.SentStreams` (112 bytes
  each, one per `sent_app` slot), and the packets a loss timer declares
  (`RecoveryDriver.poll`) go to `Conn.onPacketsLost`; losses an acknowledgment
  declares are handled inside `feed`. A full `sent_streams` is `error.NoSpace`
  from `writeStreams` before anything is sealed. `quic-io` does both, so its
  connections survive a lost packet of stream data or flow control, and it
  fires its loss timers before it parks, flushing what they made owed: a lost
  tail of stream data, a HANDSHAKE_DONE, or a MAX_* frame goes out when the
  timer fires, not at the sender's next wake or after an unrelated datagram or
  the idle timeout.
- `Conn.writeFlowControl` seals every frame `Conn.flowControlOwed` reports in
  one 1-RTT packet and records which packet carried the newest of each, which
  is what lets a loss of it be repaired. It does the recording itself:
  `Conn.onFlowControlSent` is gone, because only the machine knows the packet
  number a raise went out under.
- `Conn.Opening.authenticate`: opens a first Initial's packet under the keys its
  Destination Connection ID seeds, in a copy, before any `Conn` is built, so a
  server can tell a packet that opens from a header that merely parses.
- `quic-io`'s `Stream.Reader` and `Stream.Writer`, as `std.Io.net` has them: a
  QUIC stream can be handed to anything that takes a `std.Io.Reader` or a
  `std.Io.Writer`. The peer's FIN reads as `error.EndOfStream`, and after
  `error.ReadFailed` or `error.WriteFailed` the adapter's `err` names what the
  stream reported, such as `error.StreamReset`. The hq examples now use them.
- `tools/interop_go`: a quic-go (v0.65.0) hq-interop client, a QUIC stack that is
  not ours, and `just interop-go`, which builds it with `go build`, runs it
  against `hq_server`, and fails unless it prints the body. It skips with a
  message when `go` is not on PATH, and the dev shell now provides it. Known
  limit: it fails today, because `baskingspot/tls`'s server refuses the
  X25519MLKEM768 key share quic-go leads with (`HybridServerUnsupported`).
- `tools/interop_go_xnet`: a golang.org/x/net quic (v0.62.0) hq-interop client
  and `just interop-go-xnet`, the same GET against `hq_server` from the Go
  team's own QUIC stack. Known limit: it fails today for the same
  `HybridServerUnsupported` reason as `just interop-go`.
- A server sends HANDSHAKE_DONE (`Conn.writeConfirmation`, and `quic-io`'s
  `flush` calls it) once its handshake is confirmed, so a client such as quiche
  or ngtcp2 learns it too (RFC 9000 §13.3), and sends it again while the packet
  carrying it keeps being lost.
- `examples/hq_server.zig` and `examples/hq_client.zig`: an hq-interop server
  and client that carry one `GET` and its response over a real TLS 1.3
  handshake on loopback UDP. `just interop-hq` builds both (`zig build hq-bin`), runs them against the self-signed certificate in `tests/fixtures`,
  and fails unless the client prints the body. Both bound every wait and print
  `TIMEOUT` and exit 1 when the handshake stalls.
- The `quic-io` module: the socket half of a connection, over `std.Io`, in the
  shape `std.Io.net` has (docs/slop/api-sketch.md). A caller declares one
  `quic_io.Endpoint(quic_io.Sizing(.{ ... }))` per connection, in place (static
  or file scope: it holds every buffer and must not move); a server calls
  `listen(.{ .io, .socket, .certificate, .key, .alpn, .parameters })` and then
  `accept(io)`, a client calls `connect(.{ .io, .socket, .peer, .alpn, .trust,
  .parameters })`, and both return a `Connection` once the handshake is done.
  The old shell is gone: `Connection.init`, `Connection.Config`,
  `Connection.Accepting`, `accept(accepting, now, timeout)`, `receive`,
  `flush`, and `established`. It binds or takes a UDP socket, waits for one
  datagram at a time with a caller's timeout, opens every packet the datagram
  carries and not only the first (a client's first flight coalesces Initial and
  Handshake, RFC 9000 §12.2), feeds each one to `Conn`, and flushes whatever
  the machine owes (handshake bytes, then acknowledgments). It learns the
  peer's address from the first datagram it accepts and keeps it, dropping
  datagrams from anywhere else: following a new address is migration, and
  migration requires the path validation of RFC 9000 §9.3, which this layer
  does not do. `parameters` is a `TransportParameters` value, not bytes: the
  windows, the stream counts (all bidirectional when you set neither),
  `max_udp_payload_size`, and the connection IDs are filled in from the sizing
  and the handshake, and `max_idle_timeout` is what bounds a stalled handshake
  — without it, `accept` and `connect` wait until canceled. It builds the TLS
  handshake itself, so a caller no longer sizes or builds a driver: `listen`
  takes `.certificate` and `.key` (PEM bytes, decoded into the endpoint, so
  they need not outlive the call) and `.alpn`, and returns
  `error.InvalidCertificate`, `error.InvalidKey`, or `error.NoSpace`;
  `connect` takes `.server_name`, `.alpn`, and `.trust`, which is required —
  `.insecure` accepts a chain with no trust anchor (self-signed demos and
  tests) and `.{ .verify = policy }` checks it. The `.driver` field is gone
  from both, and with it every program-side buffer: the hq examples lose their
  42-line `Tls` wrapper and their `baskingspot/tls` import. The one knob is
  `SizingLimits.tls`, four numbers (`chain`, `alpn`, `parameters`,
  `post_handshake`) with defaults. `quic-io` imports `quic-tls`, so it needs
  the TLS build and is absent under `-Dno-tls`; `quic` stays free of crypto,
  and a program that wants its own `quic.handshake.Driver` (a stub, say) builds
  a `quic.Conn` directly. Its `Core.Storage` holds only the RESET_STREAM and
  STOP_SENDING records `quic-io` composes itself. The machine stays sans-I/O
  and allocator-free.
- `quic-io` has a loopback test with two real sockets: one seals an Initial,
  the other receives it and sends back the acknowledgment it owes.
- The `quic-tls` module: a real TLS 1.3 driver for `Conn.tls`, over
  `baskingspot/tls`'s step core. It is built by default and `-Dno-tls` leaves
  it out. It carries transport parameters both ways (RFC 9001 §8.2), reports
  handshake and application secrets per level, ALPN, and a server's
  confirmation, and maps a peer's TLS alert to its CRYPTO_ERROR code (§20.1 of
  RFC 9000). `tests/tls_loopback.zig` runs a full handshake between two `Conn`s
  with real certificates and exchanges a stream each way. HelloRetryRequest,
  0-RTT, post-handshake key updates and tickets, and client authentication are
  refused with named errors, not emulated. A driver's storage is
  `Storage(limits)`: it owns the engine and every buffer the engine needs,
  derived from four numbers (`chain`, `alpn`, `parameters`,
  `post_handshake`), with no allocator. A caller writes `var storage:
  driver.Storage(.{}) = undefined; storage.init();`, then
  `storage.credentials(certificate_pem, key_pem)` for a server, then
  `storage.start(config, random)` for the `quic.handshake.Driver`, and
  `storage.deinit()` after; a limit exceeded is `error.NoSpace`, where the
  engine formerly reported `HandshakeFailed` for a ClientHello that did not fit
  its buffer. `Fixed(limits)` is the part the limits fix before any certificate
  exists, and `Fixed.start` takes the handshake's buffers as a `Flight` of
  `Flight.lengths(limits, role, chain)`; the engine is `storage.fixed.engine`,
  and the slice-by-slice struct a `Tls` engine sits over is now `Buffers`
  (`Tls.init(buffers, config, random)`, unchanged). `quic-tls` also exports
  `Credentials` and `Trust`. `Storage(.{})` is 23,760 bytes, 22,720 before a
  flight was sized for the transport parameters extension the
  EncryptedExtensions carries too (RFC 9001 §8.2).
- `Conn.clientConfig` builds a client's configuration from the name it invents
  for the server, its own connection ID, and its loss state, mirroring
  `Opening.serverConfig`. The two numbers the Initial keys depend on cannot
  disagree when one call sets both.
- `Conn` asserts, in debug builds, that it is still at the address it was first
  used from. A caller builds a `RecoveryDriver` over `&conn.app.?.recovery`, so a
  connection that moves leaves the driver writing through pointers into nobody's
  storage. The assertion catches the move on the next call instead of days later.
- `Conn.acksOwed` reports every packet number space that owes an acknowledgment
  in one call, lowest first, as `Conn.flowControlOwed` does for the window
  frames. `ackOwed` and `writeAck` still take a space; the summary removes the
  loop where a caller either knew the three-space enum or forgot one.
  `Conn.writeAck` sizes both of its buffers from `Conn.range_capacity` rather
  than one received range, so eight fragments fit without overflowing the
  varint scratch into a panic.
- `Conn.installSpaces` installs the packet number spaces the TLS driver has
  reported secrets for, hands over the transport parameters once, and discards
  the Handshake keys on confirmation. It is separate from `writeHandshake`,
  which calls it and then drains a message: a server with nothing to send
  installs its 1-RTT keys with `installSpaces` instead of calling a write
  function and getting null. It asks the driver for its cipher suite only where
  a traffic secret exists to protect with the answer: a client's driver cannot
  know the negotiated suite before ServerHello, so a placeholder answer cannot
  refuse the connection over a suite nobody chose, and the refusal happens at
  the moment a secret arrives.
- `Conn.joinStream` takes up the sending half of a stream the peer opened. It is
  a different act from `Conn.openStream`, which now opens only the stream IDs
  this endpoint initiates and refuses the peer's with `error.WrongDirection`;
  joining answers on the peer's stream and a one-way one is refused the same
  way. A caller that sent on a peer's stream by calling `openStream(id, limit)`
  calls `joinStream(id)`.
- `Conn` parses and adopts the peer's transport parameters from the handshake
  itself, so `Config.send_limit`, `Config.send_streams`,
  `Config.peer_max_streams`, and `Config.max_ack_delay` are gone: the driver's
  parameters set those limits. Read what was adopted from `Conn.peer` (a
  `Conn.PeerParameters`, null until the handshake delivers it), which carries
  the peer's three initial per-stream limits
  (`initial_max_stream_data_bidi_remote`, `bidi_local`, and `uni`), the
  connection-wide allowance, the stream counts, and `max_ack_delay`, so opening
  or joining a stream takes its limit from the machine instead of a number
  handed in again at each call. A machine with no driver sets `Config.peer`
  instead, and passing both with a driver is an assertion. `installSpaces` and
  `writeHandshake` return `error.TransportParameter` when the parameters are
  missing at the 1-RTT secrets, will not decode, or contradict the connection
  IDs of §7.3, and the caller closes with TRANSPORT_PARAMETER_ERROR (0x08). A
  driver must carry this endpoint's own parameters with
  `initial_source_connection_id` set (a server also sets
  `original_destination_connection_id`), and the encoded `initial_max_data`
  and `initial_max_streams_*` must equal `receive_limit` and `max_streams_*`,
  which `installSpaces` asserts. An ACK's delay is scaled by the peer's
  `ack_delay_exponent`; `Config.ack_delay_exponent` is only the one this
  endpoint advertises.
- `Conn.writeStreams` reports `Packet.remaining`: the payload room the packet was
  given and did not use, when the offer list ran out before the room did. The
  congestion window is the caller's, so the machine cannot say how much of it is
  left; this says whether the last packet bought everything the application had,
  so a caller writing several packets can tell a full window from an idle stream.
- `Conn.Opening.fromDatagram` reads a client's first Initial, refuses anything
  that is not one, and copies its two connection IDs into the caller's storage.
  `Opening.serverConfig` turns that into a `Conn.Config` seeded from the
  datagram: the client's Destination Connection ID is the Initial key seed, its
  Source Connection ID is the reply's destination, and the server's own
  Connection ID is the caller's, because the machine holds no entropy. Filling
  those three by hand is how a server ends up with a handshake that never opens.
- `Conn.feed` and `Conn.Datagram.next` report the streams a packet changed, in a
  caller-owned list returned as `Opened.streams`: one record per stream with
  `readable` set when new bytes became contiguous and `finished` set when the
  FIN completed the stream. Both calls take the list next to the frames array,
  and a frame that changed nothing the application can see adds no record. An
  application no longer scans the stream table after every packet.
- `Conn.init` asserts that no two stream buffers share storage: not two slots
  over one ring, and not the send buffer that is also the receive ring of the
  same stream. A shared buffer is two byte budgets overwriting each other while
  neither half can detect it. A caller that aliased its storage was silently
  corrupting both streams and now gets a panic at construction.
- `examples/echo.zig` is the hello world: a `quic-io` server and client in one
  process, a real TLS 1.3 handshake with the fixture certificate, and one stream
  echoed back; `just example` runs it. `examples/machine.zig` is the same
  exchange for embedders, over `Conn` and a `quic.Storage` with a faked
  handshake and a lost packet resent; `just machine` runs it. The machine
  example's first version found the gaps recorded in
  `docs/slop/connection-machine.md`.
- `Conn.writeStreams` packs several streams into one packet from the caller's
  ordered offer list, up to the caller's payload budget, the peer's
  connection-wide allowance, and the output buffer, and describes what it wrote
  so a lost packet can be answered from the caller's own record of it. It
  replaces `Conn.writeStream`, which is removed, not deprecated: a caller that
  wrote `writeStream(id, max_len, frames, out, now)` writes
  `writeStreams(.{ .offers = &.{ .{ .stream_id = id, .length = max_len } },
  ... })` and gets the packet's number, length, and carried frames back instead
  of a bare byte count. `Conn.Packing.written` holds one record per STREAM
  frame rather than one per offer: a packet carries at most
  `Conn.stream_frames_per_packet` (four), and an offer with lost ranges takes
  one frame per range, so a shorter list stops the packet early and `consumed`
  says where to resume.

- `varint` decodes and writes the RFC 9000 §16 variable-length integer, in all
  four widths. `decodeMinimal` rejects a width wider than the value needs, which
  is what the frame type requires, and owns `error.NonMinimal` with its own
  `DecodeError`; `decode` returns `varint.Error`, which is `error{Truncated}`
  alone, so the three callers that carried an `unreachable` arm for it no longer
  need one. `varint.size` takes a `u62` instead of a `u64`, so the value it
  measures must have an encoding: a caller passing a `u64` adds `@intCast`
  after its own range check, and `varint.write` stays the one place that
  refuses `error.Overflow`.
- `Cursor` and `Writer` read and write caller-owned bytes at a `u32`
  position.
- `packet` reads and writes every RFC 9000 §17 header: Initial, 0-RTT,
  Handshake, Retry, Version Negotiation, and the short header.
  `packet.parseInvariant` reads the connection IDs and the version from a long
  header without keys, which is what answering with version negotiation needs.
- `packet_number` picks the width of the truncated packet number and recovers
  it at the receiver (§17.1).
- `frame` reads and writes every RFC 9000 §19 frame. `Ack.ranges` walks the
  Gap and ACK Range Length pairs without copying them, a run of PADDING is one
  frame, and `frame.read` rejects a frame type that is not one byte (§12.4).
- `error_code` has the RFC 9000 §20.1 transport codes, the CRYPTO_ERROR block,
  and `error_code.forFrameError`, which names the code that closes a connection
  over a frame that will not decode.
- `InitialSpace` is deleted: it was the Initial-level prototype the machine
  replaced, unexported since then and unused, and not a connection of its own —
  no handshake, no retransmission, no loss recovery, no Retry. Its work is
  `Conn`'s: deriving both Initial keys from the connection ID, sealing and
  opening Initial packets, tracking the packet number in each direction, and
  turning what it received into an ACK frame. It carried the second
  `largest_acked` this package spent a note arguing against; its range-table
  tests moved to `Conn.Space.record`, its receive path fuzzing became a target
  over `Conn.Datagram`, and `AGENTS.md` records where the job lives now.
- `Conn.flowControlOwed` reports the MAX_DATA and MAX_STREAM_DATA frames the
  application's reads have made due, and `Conn.writeFlowControl` seals them and
  records the raises. A frame that never left does not widen a window.
- `Conn` is the connection machine: it derives the Initial keys, seals and
  opens Initial packets, tracks packet numbers both ways, records the ranges it
  received, and builds the ACK frame it owes, and the A.2 client Initial is its
  golden test. It records a packet's number and range only after its frames
  parse, so a packet with a frame that will not parse is never acknowledged. An
  ACK-only packet is not ack-eliciting and is not recorded, so `acksOwed`
  answers false for it and `quic-io` does not acknowledge it back: two
  endpoints that acknowledged each other's acknowledgments would refresh the
  peer's idle timer forever, and `error.IdleTimeout` could never fire while the
  application made no progress (RFC 9000 §13.2.1).
  `Conn.Opened.ack_eliciting` says which a packet was, true unless every frame
  in it was ACK, PADDING, or CONNECTION_CLOSE.
- `just interop` builds `tools/interop.zig` and runs it against `quiche-client`:
  a Retry it must echo back, and a version list it must not negotiate. It skips
  with the build command when quiche-client is absent, which is the only path
  that has run here. Its step installs the binary it builds, as the other
  developer tool's step does, so `./zig-out/bin/interop` exists.
- `StreamTable` is a fixed-capacity id-to-slot table over caller storage: it
  finds a stream in constant time through a hash index kept inside each
  `StreamTable.Slot` (32 bytes on 64-bit targets, no extra caller slice), so
  `get`, `open`, and `close` stay cheap with thousands of streams. `iterator`
  is dense but unordered, because `close` moves the last live slot into the
  freed one. It refuses a stream past capacity with `error.TableFull`, and never
  evicts or owns a stream's buffers.
- `ReceiveStream.onData` reports backpressure instead of an error when the
  caller's ring is full, leaving the stream untouched. The reassembly table's
  own limit is `error.TooManyGaps`.
- `RecoveryDriver` is the timer side of RFC 9002: one deadline across every
  packet number space (a due loss time beats a probe), and the event to service
  when it passes. It holds no clock; the caller passes the time. Firing changes
  the state the deadline is computed from, so two calls at the same instant
  cannot both fire. `Recovery.Space.discard` implements the §6.4 cleanup that
  keeps the path's RTT.
- `connection_setup` is RFC 9000 §6: a server builds a Version Negotiation
  packet by echoing the connection IDs it saw, a client's handling of one can
  never return a different version (the §6.2 rule, expressed as the return
  type), and a Retry is built and validated with the RFC 9001 §5.8 integrity
  tag. `connection_setup.Client` is the client side of "one Retry, only before
  the first response".
- `SendStream` is the §3.1 sending state machine over caller storage: it hands
  out segments bounded by the peer's limit, emits the zero-length FIN at the
  final size, tracks out-of-order acknowledgments to a contiguous offset, and
  answers a STOP_SENDING with a reset when §3.5 requires one.
  `SendStream.write` returns `Error!void`: it appends every byte it is given or
  refuses the whole write with `error.NoSpace`, so a short write cannot exist
  and a caller has no count to check; a caller that ignored the count it used
  to return was writing an empty stream and closing it. `SendStream.onAck` with
  a length of zero — the acknowledgment of a FIN sent on its own (RFC 9000
  §19.8) — moves Data Sent to Data Recvd once everything before it is
  acknowledged, so a stream finished after its data went out reaches a terminal
  state and `Conn.closeStream` frees it. `SendStream.end` is
  `SendStream.finish`, and it can no longer publish a truncated stream because
  nothing can be truncated.
- `ReceiveStream` reassembles out-of-order data into a contiguous stream in a
  ring the caller owns, enforces the §4.1 stream limit as FLOW_CONTROL_ERROR,
  pins the §4.5 final size, and reports the MAX_STREAM_DATA it owes.
  `ReceiveStream.readReset` returns `ReceiveStream.Reset` with both
  `error_code` and the exact wire `final_size`; `Driver.Event.stream_reset`
  carries the same `final_size` alongside `stream_id` and `error_code`.
- `FlowControl` is the connection-level §4.1 counter for both directions, and
  `stream_id` is the §2.1 arithmetic for the four stream kinds.
  `FlowControl.nextLimit` raises the limit by the window the receiver keeps
  open, not by a fixed 16 KiB: `FlowControl` remembers its window, and a raise
  is due once half of it is consumed, so a caller that read a few bytes owes no
  frame for every read call.
- `Congestion` is the NewReno part of RFC 9002 §7 that is about correctness:
  bytes in flight, the §7.2 initial and minimum window, slow start, congestion
  avoidance with a carried residue, and one window reduction per recovery
  period. `onPacketsLost` returns the recovery period's start, so a test can
  assert one loss episode halves the window once instead of inferring it.
- `Recovery` splits into the connection-wide state (`rtt`, `pto_count`) and a
  `Space` per packet number space, over caller-owned sent-packet storage, so a
  full table is `error.NoSpace` and never a forgotten packet.
- `Recovery` does RFC 9002 §5 and §6 for one packet number space: RTT
  estimation with the A.7 update order, the packet and time thresholds, and the
  probe timeout with backoff and the client's two-probe rule. No congestion
  control (§7), no timers of its own, no I/O. `SentPacket` carries
  `sent_bytes`, and the events carry the records plus byte totals, which is
  what a controller reads. `Recovery.Events` takes the caller's storage:
  `Recovery.Events.init(acked, lost)` replaces the fixed 64-record arrays, so a
  space is not limited to 64 packets in flight, and a report smaller than the
  sent table is `error.NoSpace` from `onAckReceived` or `onTimeout`, refused
  before anything moves. There is no `Recovery.sent_packets_max`.
- `Recovery` now decides persistent congestion (RFC 9002 §7.6.2) and reports it
  with the loss event, using the §7.6.1 duration that always includes
  `max_ack_delay`.
- `protection.deriveKeys` takes the traffic secret as a slice and refuses one
  whose length does not match the suite, instead of assuming 32 bytes.
- `protection` seals and opens RFC 9001 §5 packets: Initial keys from the
  connection ID (§5.2), the AEAD nonce (§5.3), and AES or ChaCha20 header
  protection (§5.4). `protection.Suite` covers AES-128-GCM and
  ChaCha20-Poly1305; TLS_AES_256_GCM_SHA384 is not wired up yet.
- `hkdf.expandLabel` is the TLS 1.3 derivation with the `quic key`, `quic iv`,
  `quic hp`, and `quic ku` labels.
- `TransportParameters` reads and writes every RFC 9000 §18.2 parameter,
  including `preferred_address`. It refuses a duplicate, an out-of-range value,
  and a server-only parameter sent by a client, and it ignores a parameter this
  version does not define.
- `Conn` wires streams: a STREAM frame opens the stream if this is the first
  one (§2.1), its bytes go into the stream's `ReceiveStream` ring, and the
  connection-wide receive window counts the highest offset reached (§4.1). A
  table with no free slot is `error.StreamLimit`, which the caller closes the
  connection with (STREAM_LIMIT_ERROR, §4.6), not a dropped packet. `Conn.stream`
  hands the caller the stream halves, `Conn.writeStreams` seals the next
  `SendStream` segment into a packet clamped by the peer's connection allowance,
  and `Conn.onMaxData` raises that allowance. `Conn.Config` gained `stream_slots`,
  `streams`, `receive_limit`, and `send_limit`; `Conn.Stream` is the caller's
  per-stream storage. `Conn.init` asserts `streamsValid`, which checks that every
  receive ring holds the per-stream limit that stream advertises (§4.1) and that
  the table has one slot per stream, so a configuration that cannot hold its own
  windows fails at setup instead of turning a peer's frame into `error.NoSpace`
  or a runtime table overflow.
- `Conn` parses the frames of every packet it opens. CRYPTO frames are
  reassembled per level and handed to the TLS driver in order; PADDING is
  consumed; every frame the machine has no home for comes back to the caller as
  `Conn.Opened.frames`, borrowed from the payload and in wire order.
  `Conn.Opened` is `space`, the parsed `frames`, and `payload`, and `Conn.feed`
  and `Conn.Datagram.next` take the caller's array for the frames the machine
  did not act on; `Conn.Config.crypto` is the CRYPTO reassembly storage per
  level. A STREAM frame is not handed back, because the machine has a home for
  it, and a STREAM frame in an Initial or Handshake packet is
  `error.WrongFrameSpace` (§12.4). A frame that will not parse is a connection
  error (§12.4) and not a dropped packet: only a packet that will not unprotect
  is dropped.
- `CryptoStream` reassembles one encryption level's CRYPTO stream (RFC 9000
  §19.6) over a ring the caller owns: bytes that arrive past a gap wait there,
  and every run that becomes contiguous comes back as one or two borrowed
  slices. A frame that would put the end of the stream further past what the
  ring holds is `error.NoSpace`, never a silent truncation, and the run is
  booked before the bytes are copied, so `error.TooManyGaps` leaves the ring as
  it found it.
- `handshake.Suite` names the five TLS 1.3 cipher suites, and
  `handshake.VTable.suite` is a required call: the machine derives keys for the
  suite the driver reports or refuses with `error.UnsupportedCipherSuite`. It
  never falls back to AES-128-GCM.
- `handshake` is the TLS seam: a vtable of eight calls that a driver implements
  and the machine calls — `feed` with CRYPTO payloads per level, `next` for the
  bytes to send back, `secrets` per level, our and the peer's transport
  parameters as opaque bytes, `confirmed`, `alpn`, and `errorCode` for the
  CRYPTO_ERROR range. No record layer, no clock, no allocator, and every slice
  borrowed. `handshake.Stub` is a scripted driver for a caller that has none.
- `Conn.writeHandshake` drains the TLS seam's messages: each call installs what
  the driver reported (`Conn.installSpaces`) and writes its next message as a
  CRYPTO frame at the level it named, so a caller loops until it returns null.
  `Conn.Config` takes the driver and the encoded parameters; without a driver the
  call writes nothing.
- `Conn.Datagram` walks one datagram packet by packet (RFC 9000 §12.2): long
  headers delimit themselves with their Length field, a short header runs to the
  end, a packet that will not open is counted in `dropped` and the walk
  continues (RFC 9001 §5.5), and bytes with no readable end stop the walk. It
  reuses one plaintext buffer, so the caller pulls each packet's frames in turn.
- `Conn.discard` drops a packet number space and its keys (RFC 9001 §4.9, RFC
  9000 §17.2.2.1): the key material is zeroed, the space becomes absent, and a
  packet that arrives for it afterwards is `error.NoKeys` for the datagram walk
  to drop. `Conn.Space.discard` is the same at the space level, for a caller
  that holds a copy. A discarded space takes its loss state with it: the
  space's `Recovery.Space` lives in the caller's `Loss.spaces`, and
  `Conn.discard` empties it before the keys (RFC 9002 §6.4), so a timer a
  caller's `RecoveryDriver` already holds for that space has nothing to fire.
  `Recovery.Space.discard` marks the space discarded, which is what stops
  §6.2.2.1's anti-deadlock probe from re-arming itself forever.
- `Conn` carries the connection IDs, not each space: `Conn.Space` holds keys,
  counters, and received ranges only. A discarded space no longer takes the
  connection's identity with it, so a space can be created after another one is
  gone. `Conn` holds the three packet number spaces of RFC 9000 §12.3 and picks
  one from the packet's form and type: `Conn.feed`, `Conn.writeFrames`,
  `Conn.writeAck`, and `Conn.ackOwed` take the space they act on, and a space
  without traffic keys is `error.NoKeys`. `Conn.initial` is `?Conn.Space`,
  because RFC 9000 §17.2.2.1 discards the Initial keys at the two moments it
  names — a client's first Handshake packet sent, a server's first one
  processed — so a late Initial packet after that is dropped by the datagram
  walk, and all three spaces follow the same rule: absent means no keys.
  `Conn.writeAck` with nothing received is `error.NothingToAcknowledge`, and
  `Conn.feed`'s error set has no `NotInitial`.
- `Conn` drives loss recovery. `Conn.Config` takes `loss`, a `Conn.Loss` of
  the caller's `Recovery`, its three sent-packet tables, and `max_ack_delay`,
  `ack_delay_exponent`, and `peer_address_validated`. `Conn.Loss` carries
  `spaces`, the caller's storage for the three `Recovery.Space` values, and
  each `Conn.Space.recovery` is a pointer into it, so loss state lives outside
  the connection and a `RecoveryDriver` built over the caller's storage keeps
  working when a `Conn` moves; `conn.app.?.recovery` is the same syntax through
  the pointer. Each `Conn.Space` holds a `Recovery.Space` over the table for its
  packet number space, an incoming ACK is acted on instead of handed back
  (`onAckReceived`, so the RTT sample, the cleared packets, and the loss set
  land in the caller's `Recovery.Events`, where `ackedPackets()` and
  `lostPackets()` report them after `feed`), and an acknowledgment of a packet
  number this endpoint never sent is `error.InvalidAckRange` (§19.3.1 of RFC
  9000). `Conn.recoveryOptions` is public, because the driver takes the options
  on every call and the connection is where the peer's `max_ack_delay`, the
  validated flag, and the driver's confirmation are;
  `Conn.onPeerAddressValidated` is the caller's half of the §6.2.1 rule.
- `Conn.Write` says what the caller knows about a packet the machine is
  sealing: its send time, whether it is ack-eliciting (§13.2.1), and whether it
  is in flight (§7.1 of RFC 9002). `Conn.writeFrames` records every such packet
  in the sent table, which is what an acknowledgment and the loss timer act on.
  An ACK-only packet (`Conn.Write.acknowledgment`) is neither, so it takes no
  room in the table. The machine holds no clock: `Conn.feed`,
  `Conn.Datagram.next`, `Conn.writeFrames`, `Conn.writeAck`,
  `Conn.writeStreams`, and `Conn.writeHandshake` take `now` (§5.1 of RFC 9002),
  and `feed` and `Datagram.next` also take the caller's `Recovery.Events`,
  which describes the one call.
- `Conn.close` seals a CONNECTION_CLOSE (§19.19) in the highest-numbered space
  that has keys, a transport code (§20.1) or the application's own, with the
  optional diagnostic reason, and puts the connection in the closing state.
  `Conn.State` is `open`, `closing`, or `draining` (§10.2.1 and §10.2.2): a
  closed connection answers `error.Closed` to `feed` and to every writer except
  `close` itself, `ackOwed` is false, and a peer's CONNECTION_CLOSE comes back in
  `Opened.frames` with the code it was given.
- `Conn` owns the client's handshake attempt (`connection_setup.Client`), so the
  §6.2 rule "discard a Version Negotiation after anything else arrived" is the
  machine's to enforce rather than the caller's to remember.
  `Conn.onVersionNegotiation` answers with `connection_setup.VersionNegotiation.Action`,
  which has no "change version" branch, and a server gets `error.WrongRole`
  because it has no attempt. A 1-RTT packet sent records §17.2.5.2's deadline for
  accepting a Retry.
- `Conn.Config.crypto_sent` is the caller's per-level buffer for the CRYPTO bytes
  this endpoint sends, and `Conn.replayCrypto(space)` returns them from offset
  zero (§13.3). A lost Initial or Handshake packet can now be re-sent, which it
  could not before: the machine handed the bytes to the TLS driver and kept only
  an offset. The capacity is the caller's, a message that does not fit is
  `error.NoSpace` before any of it is framed rather than a truncated flight
  (CRYPTO_BUFFER_EXCEEDED, §20.1), the replay is idempotent, and a discarded
  space replays nothing. `Conn.Space.crypto_sent_bytes` is gone: the buffer's
  length is the offset.
- `Conn.onRetry` completes the client's side of RFC 9000 §17.2.5: it discards a
  Retry that does not name this endpoint's connection ID, validates the integrity
  tag (§5.8 of RFC 9001), refuses a second one or one that arrives after the
  server has spoken, and on acceptance adopts the Retry's connection ID and token
  and rekeys the Initial space from the new Destination Connection ID (§5.2 of
  RFC 9001). Packet numbers continue rather than restarting (§17.2.5.3), the
  packets sent under the old keys are dropped rather than declared lost, and the
  handshake bytes stay in `replayCrypto(.initial)` so the ClientHello can go out
  again. `Conn.Config` gained `token`, which every Initial carries (§8.1.2), and
  `retry_storage`, where the adopted connection ID and token are copied so the
  machine never points into a datagram the caller will reuse.
- `Conn.closeStream` frees a stream's slot once both halves are finished and
  returns the credit the peer spent on it, which `Conn.flowControlOwed` now
  offers as a MAX_STREAMS frame (RFC 9000 §4.6, §19.11) and
  `Conn.writeFlowControl` records. A stream this endpoint opened frees its slot
  and grants nothing, because no credit was spent on it. A stream that is not
  finished is `error.StreamState` rather than a freed slot, so a peer's next
  frame cannot reopen it over the same buffers. `Conn.Config` gained
  `max_streams_bidi` and `max_streams_uni`, the counts this endpoint advertised,
  and `init` asserts the table can hold them both.

### Changed

- The TLS dependency now uses commit `1b260fed6661736e36997dbe480f8f0b00fab3ed`
  for URI SAN policy helpers. Consumers that also depend on TLS must pin the
  same commit and crypto backend.
- A public data struct no longer defaults its fields, so a bare `.{}` or a
  partial literal stops compiling and the defaults live in one named place.
  `Conn.Stream.init` and `Conn.Stream.empty` build a stream slot,
  `StreamTable.Slot.empty` and `io.Core.Slot.empty` a free slot,
  `io.Core.Record.empty` a free record, `CryptoStream.Delivery.empty` a
  delivery with nothing in it, `Recovery.Rtt.init` a fresh estimator,
  `Recovery.init` a connection's loss state (both constants, not functions),
  `Recovery.Timer.unarmed` and
  `RecoveryDriver.Deadline.unarmed` a timer with nothing to fire,
  `Recovery.Timeout.loss` a loss timeout, and `Conn.StreamLimits.empty`,
  `Conn.PeerStreamLimits.empty`, `Conn.SentStreams.empty`,
  `Conn.CryptoStorage.empty`, `Conn.SentCrypto.empty`,
  `Conn.StreamEvent.empty`, `Conn.PeerParameters.defaults`, and
  `TransportParameters.empty` the zero of each. `TransportParameters`
  requires `disable_active_migration` and `grease_quic_bit`, and
  `Conn.Close` requires `application`, `frame_type`, and `reason`, so a
  caller that left them out says what it means. The structs a caller hands
  to a function as a bag of knobs (`Conn.Config`, `Conn.PeerParameters`,
  `Recovery.Options`, `io.SizingLimits`, `io.Socket.Options`,
  `packet.LongToWrite`, `packet.RetryToWrite`, `packet.ShortToWrite`,
  `tls.Limits`, `tls.Stub`, `storage.Limits`, `storage.Setup`, and the
  `Endpoint.listen`/`Endpoint.connect` configurations) keep their field
  defaults.
- A server now respects RFC 9000 §8.1's anti-amplification limit.
  `Conn.serverConfig` starts it unvalidated, `Conn.amplificationBudget`
  reports how many more bytes it may send — three times what it has received,
  and null once the peer proves it can receive by sending a Handshake packet
  — and `quic-io` builds every packet under a payload cap of that budget, so
  the bytes on the wire are bounded and never the caller's buffer. A packet
  the cap cannot hold is not sent: a handshake message is now copied into
  `Config.crypto_sent` whole and sent in chunks, so one larger than a datagram
  goes out over several instead of being refused, and an ACK, window update,
  HANDSHAKE_DONE, or CONNECTION_CLOSE that does not fit stays owed. Every
  machine writer that builds its own frames (`writeHandshake`, `writeAck`,
  `writeConfirmation`, `writeFlowControl`, `close`) now takes the payload cap
  the caller allows, and `writeAck` and `close` return null when the cap
  cannot hold the packet. A client is never limited this way (§21.1.1.1), and
  a caller that validated an address by a token reports it with
  `Conn.onPeerAddressValidated`.
- `baskingspot/tls` v0.6.1 replaces the 0.4.6 commit pin. The handshake is the
  same on the wire; the driver moved to the release's surface. Three things a
  caller can notice. `driver.Fixed.credentials` is now fallible: tls parses the
  chain at load for the signature schemes a peer must accept, and a
  certificate signed with an algorithm this build cannot verify is
  `error.UnsupportedCertificateSignatureAlgorithm` from `credentials` instead
  of a failed handshake later. `driver.Buffers.extension_slots` is now
  `extension_sink`, a `*tls.extension_type.ExtensionSink` the caller owns for
  the handshake's life. And a server's handshake buffers grow, because a TLS
  1.3 flight may carry a 4,627-byte ML-DSA CertificateVerify: with the default
  limits and the fixture's 411-byte chain, `Sizing(.{}).listenBytes(411)` goes
  from 26,032 to 34,312 and `allocation_bytes` from 33,408 to 41,680.
- `-Dcrypto` is forwarded to `baskingspot/tls` only when set. Unset follows
  tls's own default, so quic and a consumer that also depends on tls resolve
  one shared tls package. Setting `auto`, `native`, `openssl`, `aws-lc`, or
  `boringssl` deliberately forks it; a consumer that also depends on tls must
  pass the same value. On native, `quic-io` builds with no libcrypto, OpenSSL
  headers, or pkg-config; a server needs ECDSA P-256 or P-384 credentials.
  The tls pin is the v0.6.1 release,
  `https://baskingspot.dev/tls/v0.6.1.tar.gz`, so an unset build is native. A
  consumer that also depends on tls must pin the same version.
- TLS is now built by default. `zig build` and `zig build test` include the
  `quic-tls` driver, the loopback and seam suites, and the hq-interop examples,
  and resolve the `baskingspot/tls` dependency, which needs OpenSSL headers and
  pkg-config to build. `-Dno-tls` opts out and gives the codec-only build: no
  tls, no `quic-tls`, no `quic-io`, no C toolchain. The `-Dtls` option is gone. A consumer
  who wants no C toolchain must pass `-Dno-tls` to the `quic` dependency. QUIC
  requires TLS 1.3, so a package that cannot connect was a footgun. `just
  test-no-tls` runs the codec-only suites, and CI runs it as one extra job.
- Streams are `Connection.openStream(io, .bidi | .uni)` and
  `Connection.acceptStream(io)`, then `Stream.read(io, [][]u8)` (0 is the FIN),
  `Stream.write(io, bytes)` (returns how much was queued, `error.NoSpace` once
  the non-wrapping send buffer is spent), `Stream.shutdown(io, .send | .recv |
  .both)` (FIN, STOP_SENDING, or RESET_STREAM then STOP_SENDING), and
  `Stream.close(io)`. A handle used after `close` is `error.StreamClosed`, even
  once its slot holds another stream. End the connection with
  `Connection.close(io)` (NO_ERROR) or `closeWith(io, code)`, then
  `Endpoint.deinit(io)`, which closes the socket the endpoint was given.
- Every connection runs two tasks spawned with `Io.concurrent`, so `accept` and
  `connect` return `error.ConcurrencyUnavailable` on an `Io` that cannot run
  them, and every stream operation can return `error.Canceled`. Nothing in the
  module steps, runs, or flushes on the caller's behalf any more. The tasks
  resend lost STREAM, RESET_STREAM, STOP_SENDING, and HANDSHAKE_DONE frames,
  replay CRYPTO data on loss and probe timeouts, and end the connection with
  `error.IdleTimeout` (§10.1).
- An Initial datagram is expanded to 1200 bytes (RFC 9000 §14.1), because a
  server drops a smaller one without answering. The padding is written into the
  `frames` scratch that `writeHandshake` takes, so that buffer must now hold a
  whole Initial payload; a scratch sized only for the frames fails with
  `error.NoSpace`.

- HANDSHAKE_DONE no longer appears in `Opened.frames`: a client confirms the
  handshake on the frame and discards its Handshake keys (§4.1.2 and §4.9.2 of
  RFC 9001), while a server that receives one gets `error.ProtocolViolation`
  (§19.20). `Conn.handshakeConfirmed` is public and answers per role, and the
  TLS driver's `confirmed` now counts only for a server: a client's confirmation
  is the frame, which no driver can see. `Conn.recoveryOptions` follows it, so a
  client's `max_ack_delay` starts applying when the frame arrives.
- A client adopts the name the server's first Initial gives it (§7.2): the
  Source Connection ID of that packet becomes the Destination Connection ID of
  everything it sends afterwards, copied into `Conn.Config.connection_id_storage`
  because the receive buffer is reused. A later long header with a different
  Source Connection ID is dropped with `error.WrongConnectionId` instead of being
  adopted. This is what lets the two endpoints use connection IDs of different
  lengths, which a short header has to know without a length field (§17.3.1); a
  client without the storage still refuses with `error.NoSpace`. Rekeying
  through NEW_CONNECTION_ID is not part of this.
- MAX_STREAMS no longer appears in `Opened.frames`: the machine raises the
  credit the peer grants this endpoint, ignores a count that does not increase,
  and refuses a count that permits a stream id §17.1 cannot encode with
  `error.StreamCountTooLarge` (FRAME_ENCODING_ERROR). The peer's initial counts
  come from its transport parameters, and `Conn.openStream` refuses to exceed
  them with `error.NoStreamCredit` instead of letting the peer close the
  connection later. A caller no longer sets the credit: the parameters do.
- MAX_DATA and MAX_STREAM_DATA no longer appear in `Opened.frames`: the machine
  raises the connection-wide allowance and the stream's send limit, and a
  MAX_STREAM_DATA for a peer-initiated bidirectional stream opens it as §3.2
  says. A receive-only stream, or a locally initiated one that was never
  created, is STREAM_STATE_ERROR. A caller that dispatched these frames by hand
  stops.
- A STREAM frame for a locally initiated stream this endpoint never opened, or
  for a one-way stream it opened, is now STREAM_STATE_ERROR (§19.8). A frame for
  a stream it opened and later closed is ignored: `closeStream` frees the slot,
  so the machine records the highest stream ordinal it has opened and tolerates
  a delayed frame below it (§3.3). The same record keeps a delayed STOP_SENDING
  for a closed stream from closing the connection.
- RESET_STREAM and STOP_SENDING no longer appear in `Opened.frames`. The machine
  ends the receive half on a reset and resets the sending half on a stop, and
  reports both in `Opened.streams`: `Conn.StreamEvent` gained `reset`, and
  `reset_owed` carries the code to put in the RESET_STREAM the caller sends. The
  application reads the peer's reset code with `ReceiveStream.readReset`. A
  receive-only stream in a STOP_SENDING, a send-only stream in a RESET_STREAM,
  and a STOP_SENDING for a locally initiated stream that was never opened are
  STREAM_STATE_ERROR.

### Fixed

- Reaching the AES-GCM confidentiality ceiling now delivers
  `AEAD_LIMIT_REACHED` (`0x0f`) to the peer instead of sealing a final ordinary
  packet and then discarding the close. Repeated `Conn.close` calls bypass
  automatic rotation, and a server's first automatic update waits for
  HANDSHAKE_DONE acknowledgment so loss of that frame cannot close the client
  with `KEY_UPDATE_ERROR`.
- DPLPMTUD no longer counts an oversized loss epoch when a newer ACK proves
  delivery at the same or a larger size. Loss evidence uses send time and
  packet number for reordering and checks the largest unmatched loss. MTU and
  path resets clear it (RFC 8899 §5.2).
- A server no longer decrypts, processes, or acknowledges incoming 1-RTT
  packets before its TLS handshake completes (RFC 9001 §5.7). Early application
  packets drop without changing receive state. A packet coalesced behind the
  client's Finished is processed after the state transition.
- Peer streams opened out of order now create every lower-numbered stream of
  the same type (RFC 9000 §§2.1 and 3.2). `Driver.acceptStream` returns each
  implicit stream once in ID order, and delayed frames for reclaimed IDs are
  ignored. `STREAM_DATA_BLOCKED` now creates its stream too. Creation checks
  peer credit and free slots before opening any gap.
- Peer stream creation enforces only the limit sent to the peer. An unsent local
  MAX_STREAMS grant cannot legalize a stream. `STREAM_DATA_BLOCKED` for a
  send-only stream returns STREAM_STATE_ERROR. `Driver` accepts blocked implicit
  streams without reporting them readable.
- A socket receive failure now ends the send task as well. The failure path
  wakes the parked sender, the sender exits when it sees the failure, and
  `Endpoint.accept` returns the error only after stopping the socket's tasks,
  so no task stays parked and a retry does not spawn a second pair.
- A second `Endpoint.connect` or `Endpoint.listen` on the same endpoint no
  longer reuses a connection generation. `prepare` carries each core's
  generation across the re-init and bumps it, so a `Connection` or `Stream`
  handle from the previous connection returns `error.ConnectionClosed` instead
  of naming the new one.
- A second `Endpoint.listen` or `Endpoint.connect` on the same endpoint now
  stops the previous attempt's socket tasks, closes its socket, and frees its
  stream pool, certificate chain, handshake flights, and stream tables before
  allocating the next attempt's buffers. The previous allocations were
  overwritten and leaked.
- A Retry's token now shares the Initial datagram with the replayed ClientHello
  without turning the replay into `error.NoSpace`. The driver sizes replay
  chunks against the actual long header, token included, and pads an Initial to
  the 1,200-byte floor with the same header.
- A delayed or reordered RESET_STREAM for a locally initiated bidirectional
  stream that was already closed no longer reopens the stream or panics on an
  unarmed receive buffer. The frame is ignored when the stream was previously
  opened, and a RESET_STREAM for a never-opened local stream stays
  STREAM_STATE_ERROR (RFC 9000 §3.3, §19.4).
- A failed `Endpoint.connect` stops the endpoint's socket tasks before it
  returns. A connection that had already closed on the idle timeout left the
  receive task parked in the socket until `deinit`, so a dropped handshake
  looked like a hang instead of the `error.IdleTimeout` it was.
- A server that receives a ClientHello without the
  `quic_transport_parameters` extension now closes with the
  `missing_extension` TLS alert, 0x016d, instead of completing the handshake
  and failing on the empty parameters as TRANSPORT_PARAMETER_ERROR (RFC 9001
  §8.2). The draft extension (`0xffa5`) does not satisfy the requirement. An
  extension that is present with no bytes is legal and stays distinct from an
  absent one.
- A frame in a packet number space that does not allow it closes the
  connection with PROTOCOL_VIOLATION instead of being accepted. This covers
  PATH_CHALLENGE, PATH_RESPONSE, DATA_BLOCKED, STREAM_DATA_BLOCKED,
  STREAMS_BLOCKED, NEW_CONNECTION_ID, and RETIRE_CONNECTION_ID in Initial or
  Handshake (RFC 9000 §12.4). A NEW_TOKEN sent by a client and a
  RETIRE_CONNECTION_ID for a sequence number this endpoint never issued are
  also PROTOCOL_VIOLATION (§19.7, §19.16).
- A packet with no frames closes with PROTOCOL_VIOLATION, an ACK for a packet
  never sent closes with PROTOCOL_VIOLATION rather than FRAME_ENCODING_ERROR,
  a STREAMS_BLOCKED count above 2^60 closes with FRAME_ENCODING_ERROR, and a
  frame cut short closes with FRAME_ENCODING_ERROR rather than INTERNAL_ERROR
  (RFC 9000 §12.4, §13.1, §19.14).
- A FIN sent on its own and lost after the bytes before it were acknowledged
  was never sent again (RFC 9000 §3.1, §13.3). `SendStream` reached Data Recvd
  on the bytes alone, so the peer never learned the stream ended and both ends
  waited until the idle timeout. `SendStream.onAck` now takes `fin`, whether the
  acknowledged frame carried the FIN, and Data Recvd needs that acknowledgment
  too; a caller of `onAck` passes `Conn.Written.fin` or `Segment.fin`.
- A lost MAX_DATA, MAX_STREAM_DATA, or MAX_STREAMS was never sent again. The
  limit rose when the frame left, so `Conn.flowControlOwed` had nothing left to
  report, and a peer that never heard the raise stayed blocked until the
  application read another half window. `quic-io` claimed the frame was owed
  again; it was not.
- The machine installs the driver's secrets after every packet, not only when
  the caller writes: a 1-RTT packet coalesced behind the packet that carried the
  peer's Finished was dropped for lack of keys, even though the driver had just
  reported them. `Conn.feed` and `Conn.Datagram.next` both install through one
  `commitPacket`, so a coalesced flight works at every level. The new
  `handshake.Stub.app_secrets_after_feed` holds the application secrets until
  the first `feed`, which is a real driver's timing, so a test can see the bug.
- A single ACK frame that covered more than 64 packets wrote past the fixed
  64-record `Recovery.Events` array, against a caller-owned sent table of any
  length. That was an assertion failure in a safe build and an out-of-bounds
  write in `ReleaseFast`, latent until an acknowledgment covered 65 packets. A
  style pass found it, which is the argument for doing one. The report now takes
  the caller's arrays (`Recovery.Events.init`), and a report shorter than the
  sent table is `error.NoSpace` before anything moves.
- `transport.encode` panicked on a parameter value above 2^62 - 1, which has no
  varint encoding, and wrote a connection ID longer than 20 bytes that its own
  decoder refuses. Both are `error.InvalidValue` now.
- A packet whose reserved bits in byte 0 are set, after both header and packet
  protection are removed, now closes the connection with PROTOCOL_VIOLATION
  (RFC 9000 §17.2 and §17.3.1). `Conn` read byte 0 and never looked at the two
  bits, so the packet was accepted with its frames, and a peer that got the
  header wrong saw no error. The check runs on the unprotected byte before any
  frame is read, and `Conn.Datagram.next` reports it instead of dropping the
  packet.
- An `initial_max_streams_bidi` or `initial_max_streams_uni` above 2^60 is now
  TRANSPORT_PARAMETER_ERROR (RFC 9000 §4.6). `TransportParameters.decode`
  accepted the count, which permits a stream id that a variable-length integer
  cannot carry, and the connection then had no way to refuse it. 2^60 is still
  accepted: it names ids up to 2^62 - 1, the largest there is.

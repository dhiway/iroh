//! A remote that restarts without closing its connections.
//!
//! The remote is killed by dropping the tokio runtime it runs on before anything else, so
//! its tasks are dropped without being polled again and no CONNECTION_CLOSE can reach the
//! other side.  The tests check that, and fail as a harness fault if a close got through.
//! The other side then holds connections that look alive until they reach their idle
//! timeout.  A process that is killed, or a machine that loses power, looks the same.
//!
//! Set `RUST_LOG` (for example `iroh::socket::remote_map=trace`) to see where the
//! remote-state actor sends each datagram.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use iroh_base::{EndpointAddr, SecretKey, TransportAddr};
use n0_error::{Result, StackResultExt, StdResultExt, anyerr};
use n0_future::{StreamExt, time};
use tokio::sync::{mpsc, oneshot};
use tracing::info;

use crate::{
    Endpoint, RelayMode,
    endpoint::{Connection, PathEvent, QuicTransportConfig, presets},
};

const ALPN: &[u8] = b"n0/iroh/test-restart";

/// Idle timeout of every connection in these tests.
///
/// The old connections to the killed remote close no sooner than this.  It is short so the
/// tests can cover the moment they close, and long enough that a dial which waits for
/// them fails the connect deadline below.
const IDLE_TIMEOUT: Duration = Duration::from_secs(6);

/// How long a connect to the restarted remote may take.
///
/// Well below [`IDLE_TIMEOUT`]: a connect that only succeeds once the old connections
/// have idled out fails this deadline.
const CONNECT_DEADLINE: Duration = Duration::from_secs(3);

/// How long after the reconnect the old connections may take to close.
///
/// More than one [`IDLE_TIMEOUT`]: each new path iroh tries on a dead connection, by
/// holepunching or by opening the selected path on it, starts that connection's idle
/// timer again, so a dead connection can outlive the kill by a few idle timeouts.
const OLD_CONNECTIONS_GONE: Duration = Duration::from_secs(30);

/// How long one echo, in either direction, may take while data is moving.
const ECHO_DEADLINE: Duration = Duration::from_secs(2);

fn init_logging() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init()
        .ok();
}

fn transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("valid idle timeout")))
        .build()
}

/// Which IP sockets an endpoint binds.
#[derive(Debug, Clone, Copy)]
enum Bind {
    /// IPv4 and IPv6 loopback on ports the OS picks.  IPv6 is optional.
    Loopback,
    /// IPv4 loopback on exactly this port.
    LoopbackV4Port(u16),
}

async fn bind(secret_key: SecretKey, bind: Bind) -> Result<Endpoint> {
    let builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .transport_config(transport_config())
        .clear_ip_transports();
    let builder = match bind {
        Bind::Loopback => builder.bind_addr("127.0.0.1:0")?.bind_addr_with_opts(
            "[::1]:0",
            crate::endpoint::BindOpts::default().set_is_required(false),
        )?,
        Bind::LoopbackV4Port(port) => {
            builder.bind_addr(SocketAddr::from(([127, 0, 0, 1], port)))?
        }
    };
    Ok(builder.bind().await?)
}

/// The direct addresses an endpoint is bound on, as an [`EndpointAddr`].
fn direct_addr(ep: &Endpoint) -> EndpointAddr {
    let mut addr = EndpointAddr::new(ep.id());
    for sock in ep.bound_sockets() {
        addr = addr.with_ip_addr(sock);
    }
    addr
}

/// Answers every bidirectional stream on `conn` with the bytes it received.
async fn echo_streams(conn: Connection) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        tokio::spawn(async move {
            let Ok(data) = recv.read_to_end(64 * 1024).await else {
                return;
            };
            if send.write_all(&data).await.is_ok() {
                send.finish().ok();
            }
        });
    }
}

/// Accepts connections, echoes their streams and hands each connection to `conns`.
async fn serve(ep: Endpoint, conns: mpsc::UnboundedSender<Connection>) {
    while let Some(incoming) = ep.accept().await {
        let Ok(conn) = incoming.await else {
            continue;
        };
        tokio::spawn(echo_streams(conn.clone()));
        conns.send(conn).ok();
    }
}

/// Sends `payload` on a new bidirectional stream and checks it comes back.
async fn echo(conn: &Connection, payload: &[u8]) -> Result<()> {
    let round = async {
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(payload).await.anyerr()?;
        send.finish().anyerr()?;
        let back = recv.read_to_end(64 * 1024).await.anyerr()?;
        if back != payload {
            return Err(anyerr!("echo returned different bytes"));
        }
        Ok(())
    };
    time::timeout(ECHO_DEADLINE, round)
        .await
        .map_err(|_| anyerr!("echo timed out after {ECHO_DEADLINE:?}"))?
}

/// A remote running on a current-thread tokio runtime on its own thread, so it can be
/// killed without sending a close.
///
/// Dropping the last handle to a connection queues a close and wakes the connection's
/// driver, which then sends it.  [`Self::kill`] therefore stops the runtime first and
/// drops it, which drops every task without polling it again, and only then drops the
/// endpoint and the connections the remote accepted.  No driver is left to send the
/// close, and the remote's sockets are freed, so it can restart on the same port.
struct KillableRemote {
    kill: oneshot::Sender<()>,
    thread: std::thread::JoinHandle<()>,
    addr: EndpointAddr,
    bound: Vec<SocketAddr>,
}

impl KillableRemote {
    /// Starts the remote.  With `dial`, the remote also opens two connections to that
    /// address and moves data on each before it reports that it has started.
    async fn start(
        secret_key: SecretKey,
        bind_how: Bind,
        dial: Option<EndpointAddr>,
    ) -> Result<Self> {
        let (started_tx, started_rx) = oneshot::channel();
        let (kill, mut kill_rx) = oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    started_tx.send(Err(anyerr!(err))).ok();
                    return;
                }
            };
            let leftovers = runtime.block_on(async move {
                let ep = match bind(secret_key, bind_how).await {
                    Ok(ep) => ep,
                    Err(err) => {
                        started_tx.send(Err(err)).ok();
                        return None;
                    }
                };
                let mut held = Vec::new();
                if let Some(peer) = dial {
                    for _ in 0..2 {
                        let dialled = async {
                            let conn = ep.connect(peer.clone(), ALPN).await?;
                            echo(&conn, b"before the restart").await?;
                            Ok::<_, n0_error::AnyError>(conn)
                        };
                        match dialled.await {
                            Ok(conn) => held.push(conn),
                            Err(err) => {
                                started_tx
                                    .send(Err(err.context("B dialling A before the kill")))
                                    .ok();
                                return None;
                            }
                        }
                    }
                }
                started_tx
                    .send(Ok((direct_addr(&ep), ep.bound_sockets())))
                    .ok();
                let (conns_tx, mut conns_rx) = mpsc::unbounded_channel();
                tokio::spawn(serve(ep.clone(), conns_tx));
                loop {
                    tokio::select! {
                        _ = &mut kill_rx => break,
                        Some(conn) = conns_rx.recv() => held.push(conn),
                    }
                }
                Some((ep, held))
            });
            // The order matters: no task may run once the handles below are dropped.
            drop(runtime);
            drop(leftovers);
        });
        match started_rx.await {
            Ok(Ok((addr, bound))) => Ok(Self {
                kill,
                thread,
                addr,
                bound,
            }),
            Ok(Err(err)) => Err(err),
            Err(err) => Err(anyerr!(err)),
        }
    }

    /// Stops the remote without letting it send anything, and waits until its sockets
    /// are closed.
    async fn kill(self) -> Result<()> {
        self.kill.send(()).ok();
        let thread = self.thread;
        tokio::task::spawn_blocking(move || thread.join())
            .await
            .anyerr()?
            .map_err(|_| anyerr!("remote B's thread panicked while being killed"))
    }
}

/// Fails as a fault of the test harness, not of iroh, if A has heard a close from the
/// killed remote on any old connection.  Such a run tests nothing: A would have dropped
/// the old connections and the selected path with them.
fn assert_kill_was_silent(old_conns: &[Connection], when: &str) -> Result<()> {
    for conn in old_conns {
        if let Some(reason) = conn.close_reason() {
            return Err(anyerr!(
                "harness fault {when}: A received a close from the killed remote \
                 ({reason:?}); the kill was not silent, so this run tests nothing"
            ));
        }
    }
    Ok(())
}

/// What a test learns about the connections A held to the killed remote.
struct Restarted {
    a: Endpoint,
    /// A's connections to the killed remote.  They look alive until they idle out.
    old_conns: Vec<Connection>,
    /// The remote's new endpoint, same key.
    b2: Endpoint,
    b2_conns: mpsc::UnboundedReceiver<Connection>,
    b2_addr: EndpointAddr,
    old_bound: Vec<SocketAddr>,
}

/// Which side opened the connections that A holds to B when B is killed.
#[derive(Debug, Clone, Copy)]
enum OldDialler {
    /// A dialled B: A is the client of the old connections.
    A,
    /// B dialled A: A is the server of the old connections, and its only client
    /// connection to B is the new one, so A holepunches on the new connection.
    B,
}

/// Opens two ALPN-identical connections between A and a remote B, moves data on both,
/// kills B, then starts B again with the same key with `restart_bind`.
async fn connect_then_restart(
    dialler: OldDialler,
    first_bind: Bind,
    restart_bind: impl Fn(&[SocketAddr]) -> Bind,
) -> Result<Restarted> {
    let b_key = SecretKey::generate();
    let a = bind(SecretKey::generate(), Bind::Loopback).await?;
    let (a_conns_tx, mut a_conns) = mpsc::unbounded_channel();
    tokio::spawn(serve(a.clone(), a_conns_tx));
    let dial = match dialler {
        OldDialler::A => None,
        OldDialler::B => Some(direct_addr(&a)),
    };
    let b = KillableRemote::start(b_key.clone(), first_bind, dial).await?;
    let old_bound = b.bound.clone();
    info!(?old_bound, ?dialler, "remote B started");

    let mut old_conns = Vec::new();
    for _ in 0..2 {
        let conn = match dialler {
            OldDialler::A => {
                let conn = a.connect(b.addr.clone(), ALPN).await?;
                echo(&conn, b"before the restart")
                    .await
                    .map_err(|e| e.context("echo to B before kill"))?;
                conn
            }
            OldDialler::B => time::timeout(ECHO_DEADLINE, a_conns.recv())
                .await
                .anyerr()?
                .context("A did not accept B's connection")?,
        };
        old_conns.push(conn);
    }

    b.kill().await?;
    info!("remote B killed");
    // The precondition: nothing told A that B went away.
    time::sleep(Duration::from_millis(300)).await;
    assert_kill_was_silent(&old_conns, "after the kill")?;

    let restart_bind = restart_bind(&old_bound);
    let b2 = {
        // A port freed by the kill can take a moment to become free.
        let started = Instant::now();
        loop {
            match bind(b_key.clone(), restart_bind).await {
                Ok(ep) => break ep,
                Err(err) if started.elapsed() < Duration::from_secs(5) => {
                    info!(%err, "rebinding B failed, retrying");
                    time::sleep(Duration::from_millis(100)).await;
                }
                Err(err) => return Err(err),
            }
        }
    };
    let b2_addr = direct_addr(&b2);
    info!(new_bound = ?b2.bound_sockets(), "remote B restarted");
    let (conns_tx, b2_conns) = mpsc::unbounded_channel();
    tokio::spawn(serve(b2.clone(), conns_tx));
    Ok(Restarted {
        a,
        old_conns,
        b2,
        b2_conns,
        b2_addr,
        old_bound,
    })
}

/// Connects A to the restarted B within [`CONNECT_DEADLINE`].
async fn reconnect(r: &mut Restarted) -> Result<(Connection, Connection)> {
    assert_kill_was_silent(&r.old_conns, "before the reconnect")?;
    let started = Instant::now();
    let conn = time::timeout(CONNECT_DEADLINE, r.a.connect(r.b2_addr.clone(), ALPN))
        .await
        .map_err(|_| {
            anyerr!(
                "connect to the restarted remote at {:?} did not finish within {CONNECT_DEADLINE:?}",
                r.b2_addr
            )
        })??;
    info!(elapsed = ?started.elapsed(), "connected to the restarted remote");
    tokio::spawn(echo_streams(conn.clone()));
    let b2_side = time::timeout(ECHO_DEADLINE, r.b2_conns.recv())
        .await
        .anyerr()?
        .context("restarted remote did not hand over the connection")?;
    Ok((conn, b2_side))
}

fn ports(addrs: &[SocketAddr]) -> Vec<u16> {
    addrs.iter().map(|a| a.port()).collect()
}

/// A peer that restarts on a new port without closing its connections can be reached at
/// its new address at once, and the new connection carries data both ways for longer than
/// the old connections take to idle out, through the moment they close.  After they
/// close, the new connection's path is the selected one.
#[tokio::test(flavor = "multi_thread")]
async fn restart_on_new_port_reconnects_and_moves_data() -> Result {
    new_port_case(OldDialler::A).await
}

/// As above, with the old connections dialled by the remote.  A's new connection is then
/// its only client connection to the remote, so A holepunches on it and it gets a second
/// IP path while the dead address is still selected.  None of its paths may be closed in
/// favour of the dead one.
#[tokio::test(flavor = "multi_thread")]
async fn restart_on_new_port_after_the_remote_dialled_reconnects_and_moves_data() -> Result {
    new_port_case(OldDialler::B).await
}

async fn new_port_case(dialler: OldDialler) -> Result {
    init_logging();
    let mut r = connect_then_restart(dialler, Bind::Loopback, |_| Bind::Loopback).await?;
    let new_ports = ports(&r.b2.bound_sockets());
    for port in &new_ports {
        assert!(
            !ports(&r.old_bound).contains(port),
            "restarted remote reused port {port}; this test needs a new port"
        );
    }

    let (conn, b2_side) = reconnect(&mut r).await?;

    // Both ends of the new connection are alive, so while the selected path is not one
    // of its own paths to the restarted remote, every such path must stay open.  One
    // that closes then means A gave up a working path for the dead one.  Once a path of
    // the new connection is selected, redundant IP paths may close: that is normal, and
    // it can happen before the last old connection closes.
    let (stop_watching, mut stopped) = oneshot::channel::<()>();
    let path_watch = {
        let mut events = conn.path_events();
        let new_ports = new_ports.clone();
        let conn = conn.clone();
        tokio::spawn(async move {
            let mut opened = Vec::new();
            let mut closed = Vec::new();
            let mut missed = 0u64;
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    event = events.next() => match event {
                        None => break,
                        // A lost event could be a close this test must see.
                        Some(PathEvent::Lagged { missed: n, .. }) => missed += n,
                        Some(PathEvent::Opened { remote_addr: TransportAddr::Ip(sock), .. })
                            if new_ports.contains(&sock.port()) => opened.push(Instant::now()),
                        Some(PathEvent::Closed { remote_addr: TransportAddr::Ip(sock), .. })
                            if new_ports.contains(&sock.port()) =>
                        {
                            let new_selected = conn.paths().iter().any(|p| {
                                p.is_selected()
                                    && matches!(p.remote_addr(), TransportAddr::Ip(s)
                                        if new_ports.contains(&s.port()))
                            });
                            closed.push((Instant::now(), sock, new_selected));
                        }
                        Some(_) => {}
                    },
                }
            }
            (opened, closed, missed)
        })
    };

    // Wait for the old connections' idle timeout in the background.
    let old_closed = {
        let old = r.old_conns.clone();
        tokio::spawn(async move {
            for conn in old {
                conn.closed().await;
            }
            Instant::now()
        })
    };

    // Move data both ways until well after the old connections closed.
    let started = Instant::now();
    let mut closed_at = None;
    let mut old_closed = Some(old_closed);
    let mut rounds = 0u32;
    let mut most_ip_paths = 0usize;
    let mut most_ip_paths_while_old_open = 0usize;
    loop {
        let elapsed = started.elapsed();
        let ip_now = conn.paths().iter().filter(|p| p.is_ip()).count();
        most_ip_paths = most_ip_paths.max(ip_now);
        if closed_at.is_none() {
            most_ip_paths_while_old_open = most_ip_paths_while_old_open.max(ip_now);
        }
        echo(&conn, b"from A to the restarted B")
            .await
            .map_err(|e| e.context(format!("A to B echo at {elapsed:?}, round {rounds}")))?;
        echo(&b2_side, b"from the restarted B to A")
            .await
            .map_err(|e| e.context(format!("B to A echo at {elapsed:?}, round {rounds}")))?;
        rounds += 1;
        if closed_at.is_none()
            && let Some(handle) = old_closed.take_if(|h| h.is_finished())
        {
            let at = handle.await.anyerr()?;
            info!(after = ?(at - started), "old connections idled out");
            closed_at = Some(at);
        }
        if let Some(at) = closed_at
            && at.elapsed() > Duration::from_secs(2)
        {
            break;
        }
        if started.elapsed() > OLD_CONNECTIONS_GONE {
            return Err(anyerr!(
                "old connections did not idle out within {OLD_CONNECTIONS_GONE:?}"
            ));
        }
        time::sleep(Duration::from_millis(100)).await;
    }
    let ip_paths = conn.paths().iter().filter(|p| p.is_ip()).count();
    stop_watching.send(()).ok();
    let (opened, closed, missed) = path_watch.await.anyerr()?;
    let closed_at = closed_at.expect("loop ends only after the old connections closed");
    let opened_while_old_open = opened.iter().filter(|at| **at < closed_at).count();
    info!(
        rounds,
        ip_paths,
        most_ip_paths,
        most_ip_paths_while_old_open,
        opened = opened.len(),
        opened_while_old_open,
        "data moved both ways through the old connections' close"
    );
    assert_eq!(
        missed, 0,
        "the path event stream lagged and lost {missed} events, so a path close may be unseen"
    );
    let early = closed
        .iter()
        .filter(|(_, _, new_selected)| !new_selected)
        .map(|(at, sock, _)| (at.duration_since(started), *sock))
        .collect::<Vec<_>>();
    info!(
        closed = ?closed
            .iter()
            .map(|(at, sock, new_selected)| (at.duration_since(started), *sock, *new_selected))
            .collect::<Vec<_>>(),
        old_closed_after = ?closed_at.duration_since(started),
        "paths to the restarted remote that closed (time, address, new path selected)"
    );
    assert!(
        early.is_empty(),
        "A closed working paths to the restarted remote while the selected path was not on \
         the new connection: {early:?}"
    );
    if let OldDialler::B = dialler {
        // Otherwise this run did not reach the case it is for.
        assert!(
            most_ip_paths_while_old_open >= 2 || opened_while_old_open > 0,
            "harness fault: the new connection never had a second IP path while the old \
             connections were open, so this run tests nothing"
        );
    }

    // With the dead connections gone, the new connection's own path is the selected one.
    let selected = conn
        .paths()
        .iter()
        .filter(|p| p.is_selected())
        .map(|p| p.remote_addr().clone())
        .collect::<Vec<_>>();
    let on_new = selected.iter().any(|addr| match addr {
        TransportAddr::Ip(sock) => new_ports.contains(&sock.port()),
        _ => false,
    });
    assert!(
        on_new,
        "after the old connections closed, the selected path is {selected:?}, not one of the restarted remote's ports {new_ports:?}"
    );

    r.a.close().await;
    r.b2.close().await;
    Ok(())
}

/// A peer that restarts on the same port is reachable at once.  This worked before the
/// fix as well: the old selected path reaches the new process.
#[tokio::test(flavor = "multi_thread")]
async fn restart_on_same_port_reconnects_and_moves_data() -> Result {
    init_logging();
    let mut r = connect_then_restart(OldDialler::A, Bind::LoopbackV4Port(0), |old| {
        Bind::LoopbackV4Port(old[0].port())
    })
    .await?;
    assert_eq!(ports(&r.b2.bound_sockets()), ports(&r.old_bound));

    let (conn, b2_side) = reconnect(&mut r).await?;
    for round in 0..10 {
        echo(&conn, b"from A to the restarted B")
            .await
            .map_err(|e| e.context(format!("A to B echo, round {round}")))?;
        echo(&b2_side, b"from the restarted B to A")
            .await
            .map_err(|e| e.context(format!("B to A echo, round {round}")))?;
    }

    r.a.close().await;
    r.b2.close().await;
    Ok(())
}

/// Counts the datagrams `sock` receives until it has been quiet for 300 ms.
async fn count_datagrams(sock: &tokio::net::UdpSocket) -> usize {
    let mut buf = vec![0u8; 64 * 1024];
    let mut count = 0;
    while let Ok(Ok(_)) = time::timeout(Duration::from_millis(300), sock.recv_from(&mut buf)).await
    {
        count += 1;
    }
    count
}

/// A dial to a remote whose selected path is alive sends its handshake to the selected
/// path only.  Another address the caller passes for the remote, a socket that never
/// answers, gets nothing on that dial or on a later one.  A first dial, with nothing
/// selected yet, does reach it, which shows the socket can see a handshake.
#[tokio::test(flavor = "multi_thread")]
async fn redial_with_a_live_selected_path_sends_to_it_only() -> Result {
    init_logging();
    let a = bind(SecretKey::generate(), Bind::Loopback).await?;
    let b = bind(SecretKey::generate(), Bind::LoopbackV4Port(0)).await?;
    let (conns_tx, _b_conns) = mpsc::unbounded_channel();
    tokio::spawn(serve(b.clone(), conns_tx));
    let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.anyerr()?;
    let b_addr = direct_addr(&b).with_ip_addr(other.local_addr().anyerr()?);

    let first = time::timeout(CONNECT_DEADLINE, a.connect(b_addr.clone(), ALPN))
        .await
        .anyerr()??;
    echo(&first, b"first dial").await?;
    let on_first = count_datagrams(&other).await;
    info!(
        on_first,
        "datagrams at the other address after the first dial"
    );
    assert!(
        on_first > 0,
        "harness fault: the first dial, with nothing selected, sent nothing to the other \
         address, so this run tests nothing"
    );

    // `first` stays open, so its path to B stays selected.  Each redial comes more than
    // the selected path's head start after the previous one.
    for round in 0..2 {
        let conn = time::timeout(CONNECT_DEADLINE, a.connect(b_addr.clone(), ALPN))
            .await
            .anyerr()??;
        echo(&conn, b"redial").await?;
        let got = count_datagrams(&other).await;
        info!(round, got, "datagrams at the other address after a redial");
        assert_eq!(
            got, 0,
            "redial {round} sent {got} datagrams to an address other than the live selected path"
        );
    }

    a.close().await;
    b.close().await;
    Ok(())
}

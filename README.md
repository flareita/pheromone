# pheromone

Post-quantum sessions between nodes that find each other by gossip, also
behind NAT. pheromone is the protocol of
[antwire](https://antwire.flare.it), as a Rust library any program can use.

## Using it

Add it to `Cargo.toml`:

```toml
[dependencies]
pheromone = { git = "https://github.com/flareita/pheromone", tag = "v2.0.0" }
```

Start a node, call another one by name and answer who calls:

```rust
use pheromone::{Identity, Incoming, Msg, Node, Service, Settings};

const ECHO: Service = Service::new(1);

fn main() -> anyhow::Result<()> {
    let dir = std::path::PathBuf::from("/tmp/ant");
    let id = Identity::load_or_create(&dir.join("identity.key"), pheromone::DEFAULT_KEY_BITS)?;
    let mut settings = Settings::new("echo-net", "ant-1234");
    settings.seeds = vec!["seed.example.org:11011".into()];
    let (node, incoming) = Node::start(settings, id, dir, true)?;

    // Call someone...
    let mut s = node.open("flare", ECHO, |_| false)?;
    s.tx.send(&Msg::App { kind: 0x10, data: b"hello".to_vec() })?;
    println!("{:?}", s.rx.recv()?);

    // ...or answer who calls.
    for call in incoming {
        if let Incoming::Ring(ring) = call {
            let mut s = ring.accept()?;
            while let Ok(m) = s.rx.recv() {
                if let Msg::App { .. } = m {
                    s.tx.send(&m)?;
                }
            }
        }
    }
    Ok(())
}
```

* `open` takes `name@digits`, a bare name, a fingerprint or an `ip:port`.
  For an address the closure is asked whether to trust the key it finds.
  When more than one node answers to what was typed, the error is an
  `Ambiguous` with the choices.
* A call rings as `Incoming::Ring` with the caller's name and key. Accept
  it or decline it. A caller only ever hears `not available`.
* A session carries `Msg::App` messages whose type and bytes are yours,
  plus Close, Ping and Pong.

## Concepts

* **Network.** The first argument of `Settings::new`. Nodes of different
  networks never talk and never carry each other's records.
* **Service.** What a session is for, a number from 1 to 255 that is not
  3, 4 or 5. The callee sees it before it answers.
* **Message types.** 0x10 to 0x3f and 0x60 to 0xff belong to the
  application, each message up to `MAX_DATA` bytes. The protocol keeps the
  others.
* **Flags.** Seven bits of the node's signed record are the application's,
  for example "takes chats". `Node::set_flags` changes them and
  `Node::colony` shows them for every node.
* **Names.** A name is a label, not unique. A node is shown as
  `name@digits`, such as `flare@3f9a1`, the digits being the start of its
  fingerprint: `Node::handle`, `Node::display` and `Ant::handle` give it.
  The key is what tells two nodes apart. Its proof of work makes a key
  with chosen digits expensive. `Node::set_name` changes the name of a
  running node.
* **Routers and users.** A node reachable from the internet becomes a
  router by itself. The others link to routers and are reached through
  them. Routers introduce the two sides of a call and never carry its
  data.

## Advanced

`Settings` also holds the port, the country, the seeds, the ciphers, the
port mapping (`upnp`), `local_only` for a colony that stays on a local
network, `listed` and `mode`. The limits of a network are there too, each
with its default: `key_bits` (the proof of work of every key, the same for
every node of a network), `record_gap` (one record a minute), `max_ants`
(the active nodes of a colony) and `links_per_ip`. `Node::colony_size` and
`Node::shut_out` tell how full the colony is and whether it let us in. `Node::reach` tells whether the node is a
router, linked or alone. `Node::seen` and `Node::remember_caller` give
trust on first use. `cached_colony` reads the colony saved by the last run
without starting a node.

The `test-util` feature shortens every timer and gives the `testing`
module, which builds whole colonies on one machine. Nodes built with it
cannot talk to real ones.

```console
cargo test
```

The protocol is described in [SPEC.md](SPEC.md).

## License

Copyright (c) 2026 flare. Licensed under the Apache License, Version 2.0,
see [LICENSE](LICENSE).

# Running a bootstrap node

You do not need one. A helper and a sharer find each other with the pairing
code and the public iroh relays (see [internet-pairing.md](internet-pairing.md)).

`tuna-remote-bootstrap` is a second meeting point that you run yourself. It
introduces the two computers and is not part of their session. It tells every
app that contacts it the addresses of the others it knows, so give it only to
people who may see each other's.

The project runs no public node, and `DEFAULT_BOOTSTRAP_PEERS` is empty.

## What you need

- A computer with a public IP address that stays the same, and one open UDP
  port. The examples use 4433.
- Somewhere safe for a copy of the key file.

## Start it

```sh
cargo build --release -p tuna-remote-relay --bin tuna-remote-bootstrap
sudo install -m 0755 target/release/tuna-remote-bootstrap /usr/local/bin/
sudo install -m 0644 packaging/bootstrap/tuna-remote-bootstrap.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tuna-remote-bootstrap
sudo journalctl -u tuna-remote-bootstrap -n 5
```

Open the UDP port in the firewall and, if there is one, at the hosting
provider. The log shows the line to give to both computers:

```text
clients: TUNA_REMOTE_BOOTSTRAP=<node id>@<public ip>:4433
```

Replace `<public ip>` with the real address. To start the app with it:

```sh
flatpak run --env=TUNA_REMOTE_BOOTSTRAP=<node id>@<ip>:4433 org.tunaos.Remote --live
```

To try it without systemd:

```sh
tuna-remote-bootstrap --key-file ./bootstrap.key --port 4433
```

`--relay <url>` replaces the public iroh relays, and may be repeated. The
clients still use the public ones.

## The key file

The node id is the public half of the key in this file.

- It is created with mode 0600. The program refuses to start if other users
  can read or change it.
- If you lose it, the node id changes and every client needs the new one. Keep
  a copy. With the systemd unit it is
  `/var/lib/private/tuna-remote-bootstrap/key`.
- If someone else gets it, they can run a node with your id. Delete the file,
  restart, and give out the new id.

A damaged file is an error; the program never replaces it.

## What the operator can see and do

The node sees the node IDs, IP addresses and relay URLs of the apps that contact it,
and when. It cannot see pairing codes, screens, input or chat. It can refuse
service, or fail to introduce two computers. It cannot get into a session: the
invitation is encrypted with the pairing code, and the sharer still has to
approve in the system dialog. See [security-model.md](security-model.md).

There is no limit on who may use a node or how often. Use your firewall if
you need one.

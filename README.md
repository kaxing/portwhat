# portwhat

Not knowing what port is used for what? No portblem.

See what's using your ports, spot public/network-facing exposure, and find a
free port for your next dev server. Single-file C++23 compiled or run directly
with [FTLC](https://github.com/rysana-os/ftlc). Reads local socket tables —
never sends packets.

## Run

```sh
curl -sSL https://raw.githubusercontent.com/kaxing/portwhat/main/portwhat.cpp | ftlc run -std=c++23 -x c++ -
```

Or locally:

```sh
ftlc run -std=c++23 portwhat.cpp
```

Or build a binary:

```sh
make
./portwhat
```

## Usage

```
portwhat           overview + security notes + recommended next port
portwhat next      print only the recommended port number (for scripts)
portwhat 3000 80   show status for specific ports
```

portwhat never asks for elevated privileges, so other users' sockets may show
as `unknown`. To see process details for all sockets:

```sh
sudo ./portwhat
```

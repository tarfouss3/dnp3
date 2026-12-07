# Secure Authentication reference outstation

The Secure Authentication code in dnp3-master is tested against the SAv5
outstation of opendnp3 2.1.0-RC5. That release candidate is the last opendnp3
code with Secure Authentication, it was removed before 2.1.0.

## Build

The patch makes the 2016 code build with a current compiler and OpenSSL 3, and
gives the two example programs a port and a few options. Nothing in the
protocol code is changed.

```console
$ git clone https://github.com/dnp3/opendnp3.git
$ cd opendnp3 && git checkout 2.1.0-RC5
$ git apply /path/to/dnp3-master/dev/secauth-reference/opendnp3-2.1.0-RC5.patch
$ curl -sL https://github.com/chriskohlhoff/asio/archive/refs/tags/asio-1-10-8.tar.gz | tar xz
$ mkdir build && cd build
$ cmake .. -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DSECAUTH=ON -DDEMO=ON -DSTATICLIBS=ON \
    -DCMAKE_BUILD_TYPE=Release -DASIO_HOME=$PWD/../asio-asio-1-10-8/asio/include
$ make -j8 outstation-sa-demo master-sa-demo
```

## Run

```console
$ ./outstation-sa-demo 20030 sha256-16 aes128 optional all
```

The arguments are the port, the MAC algorithm (`sha256-16`, `sha256-8`,
`sha1-10`, `sha1-8`), the key wrap (`aes128`, `aes256`), which requests are
challenged (`optional` for the critical ones, `everything` for every function
code) and the permissions of the user (`all`, `limited`).

The outstation address is 10, the master address is 1, the user number is 1
and the update key is all `FF` bytes: 32 hex digits for `aes128`, 64 for
`aes256`.

`master-sa-demo 20030 aes128` is the opendnp3 master, useful as a second
opinion.

## Tests

`live.py` starts the outstation in each configuration and drives dnp3-master
against it without a display:

```console
$ QT_QPA_PLATFORM=offscreen python dev/secauth-reference/live.py /path/to/opendnp3/build /tmp/out
```

`tap.py` is a small TCP relay that writes every byte in both directions to a
file. The recordings in `tests/test_secauth.py` were made with it, between
`master-sa-demo` and `outstation-sa-demo`:

```console
$ python dev/secauth-reference/tap.py 20031 20030 trace.txt
```

#!/bin/sh
# Run from the repository root with a local Go toolchain and Docker.
# The container has no external network. The optional Cerber benchmark
# requires a separate build of Cerber and is documented in fess-2.3.0.md.
set -eu
control=${1:-443f301}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/base" "$tmp/bin"
git archive "$control" | tar -xf - -C "$tmp/base"
cp internal/gateway/load_test.go internal/gateway/localbench_test.go internal/gateway/usage_linux_test.go "$tmp/base/internal/gateway/"
cp internal/api/journal_bench_test.go "$tmp/base/internal/api/"
chmod 755 "$tmp/bin"
export GOOS=linux CGO_ENABLED=0
case "$(docker info --format '{{.Architecture}}')" in
    x86_64|amd64) GOARCH=amd64 ;;
    aarch64|arm64) GOARCH=arm64 ;;
    *) echo "Use a native amd64 or arm64 Docker host" >&2; exit 1 ;;
esac
export GOARCH
build() {
    go test -c ./internal/gateway -o "$tmp/bin/$1"
    go test -c ./internal/api -o "$tmp/bin/db$1"
}
(cd "$tmp/base" && build control)
build new
docker run --rm -i --network none --cpuset-cpus=0-3 --cpus=4 --memory=1400m \
    --cap-drop=ALL --security-opt=no-new-privileges --user 65534:65534 \
    -v "$tmp/bin:/bench:ro" -e GOMAXPROCS=4 ubuntu:26.04 sh -es <<'RUN'
run() {
    echo "SAMPLE $round $1"
    FESS_BENCH=$s FESS_BENCH_N=$n FESS_BENCH_WORKERS=$w FESS_BENCH_PROTO=$p \
        /bench/"$1" -test.run='^TestGatewayLoad$' -test.v
}
order_for_round() {
    if [ $((round%2)) -eq 1 ]; then order="control new"; else order="new control"; fi
}
for round in 1 2 3 4; do
    order_for_round
    w=12
    n=40000
    for s in mixed large; do
        for p in 2 3; do for b in $order; do run "$b"; done; done
    done
done
s=mixed
for round in 1 2; do
    order_for_round
    for w in 1 4 32; do
        n=15000
        if [ "$w" = 1 ]; then n=5000; fi
        for p in 2 3; do for b in $order; do run "$b"; done; done
    done
    w=12
    n=30000
    p=1
    for b in $order; do run "$b"; done
done
n=360000
for round in 1 2; do
    order_for_round
    for p in 2 3; do for b in $order; do run "$b"; done; done
done
for b in control new new control; do
    echo "$b"
    /bench/"$b" -test.run='^$' -test.bench='^BenchmarkLocalPerf$' -test.benchmem -test.benchtime=300ms -test.count=2
    echo "db$b"
    /bench/db"$b" -test.run='^$' -test.bench='^BenchmarkJournal$' -test.benchmem -test.benchtime=4x -test.count=2
done
RUN

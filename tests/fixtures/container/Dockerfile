FROM busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS verify
COPY probe.txt /tmp/proof.txt
RUN test "$(cat /tmp/proof.txt)" = "This is a canary candidate. It contains no runnable application."

FROM scratch AS runtime
COPY probe.txt /proof.txt

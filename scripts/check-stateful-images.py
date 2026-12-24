"""Boot the rendered production entrypoints locally. No external credentials or cluster required."""
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
from contextlib import contextmanager

import yaml


def run(*args):
    result = subprocess.run(args, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr}")
    return result.stdout.strip()


def wait_for(check, wanted, timeout=40):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = check()
            if last == wanted:
                return
        except (OSError, http.client.HTTPException) as err:
            last = err
        time.sleep(0.5)
    raise AssertionError(f"Expected {wanted}, last response {last}")


@contextmanager
def server(objects, folder, name, filename, mount, port, *env):
    resource = "openmsp-" + name
    pod = objects["StatefulSet", resource]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    content = objects["ConfigMap", resource + "-config"]["data"][filename]
    config = folder / filename
    config.write_text(content)
    config.chmod(0o444)
    user = pod["securityContext"]["runAsUser"]
    group = pod["securityContext"]["runAsGroup"]
    uid = run("docker", "create", "--rm", "--user", f"{user}:{group}", "--cap-drop", "ALL",
              "-p", f"127.0.0.1::{port}", "-v", f"{config}:{mount}/{filename}:ro",
              "-v", f"{folder}/tls:/var/run/secrets/openmsp-internal-tls:ro",
              *env, container["image"], *container["args"])
    try:
        if name == "openbao":
            # An empty directory inside this disposable container acts as the Raft PVC.
            data = folder / "data"
            data.mkdir()
            data.chmod(0o777)
            run("docker", "cp", data, f"{uid}:/openbao/data")
        run("docker", "start", uid)
        yield uid, container
    finally:
        subprocess.run(["docker", "stop", "-t", "3", uid], stdout=subprocess.DEVNULL)


def host_port(uid, port):
    return int(run("docker", "port", uid, f"{port}/tcp").split(":")[-1])


def test_openbao(objects, folder):
    ca = ssl.create_default_context(cafile=str(folder / "tls" / "ca.crt"))
    addr = "https://127.0.0.1"
    with server(objects, folder, "openbao", "openbao.hcl", "/openbao/config", 8200,
                "-e", f"BAO_API_ADDR={addr}:8200", "-e", f"BAO_CLUSTER_ADDR={addr}:8201") as (uid, spec):
        port = host_port(uid, 8200)
        headers = {"Content-Type": "application/json"}

        def call(path, body=None):
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ca, timeout=45)
            try:
                conn.request("GET" if body is None else "POST", "/v1/" + path,
                             None if body is None else json.dumps(body), headers)
                res = conn.getresponse()
                return res.status, json.loads(res.read() or b"{}")
            finally:
                conn.close()

        def health():
            return call(spec["readinessProbe"]["httpGet"]["path"].removeprefix("/v1/"))[0]

        wait_for(health, 501)
        status, keys = call("sys/init", {"secret_shares": 1, "secret_threshold": 1})
        assert status == 200
        headers["X-Vault-Token"] = keys["root_token"]
        for boot in range(2):
            if boot:
                run("docker", "restart", uid)
                port = host_port(uid, 8200)
                wait_for(health, 503)
            assert call("sys/unseal", {"key": keys["keys"][0]})[0] == 200
            wait_for(health, 200)
            wait_for(lambda: call("sys/health")[0], 200)
            if not boot:
                status, mount = call("sys/mounts/transit", {"type": "transit"})
                assert status in (200, 204), (status, mount.get("errors"))
                status, encrypted = call("transit/encrypt/test", {"plaintext": "dGVzdA=="})
                assert status == 200
            status, clear = call("transit/decrypt/test", {"ciphertext": encrypted["data"]["ciphertext"]})
            assert status == 200 and clear["data"]["plaintext"] == "dGVzdA=="
        print("OpenBao initialized, unsealed and decrypted the same value before and after restart.")


def test_nats(objects, folder):
    with server(objects, folder, "nats", "nats.conf", "/etc/nats", 8222,
                "--tmpfs", "/data:rw,mode=1777", "-e", "POD_NAME=openmsp-nats-0",
                "-e", "NATS_AUTH_TOKEN=isolated-fixture") as (uid, spec):
        port = host_port(uid, 8222)

        def check(probe):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", spec[probe]["httpGet"]["path"])
                return conn.getresponse().status
            finally:
                conn.close()

        wait_for(lambda: check("startupProbe"), 200)
        wait_for(lambda: check("readinessProbe"), 503)
        print("The isolated JetStream member started without counting as a ready voter.")


if __name__ == "__main__":
    manifests = run("helm", "template", "openmsp", "deploy/helm/openmsp", "-n", "openmsp",
                    "--set", "global.profile=production-ha,secrets.existingSecretName=fixture",
                    "--set", "secrets.edgeMtlsSecretName=fixture-edge,bootstrapJob.enabled=false",
                    "--set", "openbao.autoUnseal.productionMode=manual")
    docs = {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(manifests) if doc}
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        folder = Path(tmp)
        tls = folder / "tls"
        tls.mkdir()
        tls.chmod(0o755)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-out", tls / "tls.crt", "-keyout", tls / "tls.key")
        (tls / "ca.crt").write_bytes((tls / "tls.crt").read_bytes())
        for file in tls.iterdir():
            file.chmod(0o444)
        test_openbao(docs, folder)
        test_nats(docs, folder)

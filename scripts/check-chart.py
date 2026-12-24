"""Exercise the rendered Kubernetes API objects. Requires Helm and PyYAML."""
import subprocess

import yaml


BASE = ["helm", "template", "openmsp", "deploy/helm/openmsp", "-n", "openmsp"]
PROD = [
    "global.profile=production-ha",
    "secrets.existingSecretName=openmsp-prod-secrets",
    "secrets.edgeMtlsSecretName=openmsp-edge-spiffe-tls",
    "bootstrapJob.initialProvider.slug=nordic-msp",
    "bootstrapJob.initialProvider.name=NordicCloudMSP",
    "bootstrapJob.initialProvider.adminSubjectId=oidc-admin-1",
]


def render(*settings, reject=None):
    command = BASE + [arg for setting in [*PROD, *settings] for arg in ("--set", setting)]
    result = subprocess.run(command, text=True, capture_output=True)
    if reject:
        assert result.returncode and reject in result.stderr, result.stderr
        return
    assert not result.returncode, result.stderr
    return {(doc["kind"], doc["metadata"]["name"]): doc["spec"]
            for doc in yaml.safe_load_all(result.stdout) if doc and "spec" in doc}


def job(objects):
    matches = [(name, spec["template"]) for (kind, name), spec in objects.items()
               if kind == "Job" and name.startswith("openmsp-bootstrap-")]
    assert len(matches) == 1
    return matches[0]


def environment(objects, deployment):
    pod = objects["Deployment", deployment]["template"]["spec"]
    return {v["name"]: v.get("value") for v in pod["containers"][0]["env"]}


if __name__ == "__main__":
    prod = render()
    old_name, pod = job(prod)
    assert job(render()) == (old_name, pod)
    for setting in ["nats.externalUrl=tls://nats.example.test:4222", "objectStore.region=us-east-1",
                    "global.imageRegistry=registry.example.test", "openbao.waitForReadyBeforeBootstrap=false"]:
        name, changed = job(render(setting))
        assert changed != pod and name != old_name, setting
    for component in ("openmsp-openbao", "openmsp-nats"):
        assert prod["StatefulSet", component]["podManagementPolicy"] == "Parallel"
        assert prod["Service", component]["publishNotReadyAddresses"]
        assert not prod["Service", component + "-client"].get("publishNotReadyAddresses")
        assert prod["PodDisruptionBudget", component + "-pdb"]["minAvailable"] == 2
    assert prod["StatefulSet", "openmsp-openbao"]["template"]["spec"]["containers"][0]["args"] == ["server"]
    render("openbao.autoInit.enabled=true", reject="operator custody")
    nats = prod["StatefulSet", "openmsp-nats"]["template"]["spec"]["containers"][0]
    assert nats["readinessProbe"]["httpGet"]["path"] == "/healthz"
    external = render("zitadel.deployInCluster=false", "global.iam.externalIssuerUrl=https://idp.example.com",
                      "global.iam.jwksUrl=https://idp.example.com/oauth/v2/keys")
    for (kind, name), spec in external.items():
        if kind in {"Deployment", "StatefulSet", "Service", "HTTPRoute", "Job"}:
            assert "openmsp-zitadel" not in name
        if kind == "HTTPRoute":
            assert all(ref["name"] != "openmsp-zitadel"
                       for rule in spec["rules"] for ref in rule.get("backendRefs", []))
    assert "openmsp-zitadel" not in str(external["NetworkPolicy", "allow-postgres-ingress"])
    slots = render("postgresql.walReplicationSlot=west_events")
    assert environment(slots, "openmsp-control-plane")["OPENMSP_WAL_REPLICATION_SLOT"] == "west_events"
    _, template = job(slots)
    assert {"name": "OPENMSP_WAL_REPLICATION_SLOT", "value": "west_events"} in template["spec"]["containers"][0]["env"]
    for sample in (0, 1):
        objects = render(f"global.telemetry.samplingRatio={sample}")
        assert float(environment(objects, "openmsp-control-plane")["OPENMSP_OTEL_SAMPLING_RATIO"]) == sample
    for enabled in ("true", "false"):
        objects = render("workerTs.connectors.gitops.kubernetes=" + enabled)
        for name in ("openmsp-control-plane", "openmsp-worker-ts"):
            assert environment(objects, name)["OPENMSP_K8S_CONNECTOR_ENABLED"] == enabled

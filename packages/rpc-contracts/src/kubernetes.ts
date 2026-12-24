import { create } from "@bufbuild/protobuf"
import {
  KubernetesScopeSchema,
  type KubernetesScope,
} from "./gen/openmsp/v1/edge_and_hub_pb.js"

export const kubernetesName = /^[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?$/
export const kubernetesNamespace = /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$/

export function parseKubernetesScope(
  config: Readonly<Record<string, unknown>>,
):
  { scope: KubernetesScope; error?: never } | { error: string; scope?: never } {
  const clusterName = config["cluster_name"]
  if (typeof clusterName !== "string" || !kubernetesName.test(clusterName)) {
    return {
      error:
        "Set cluster_name to the destination cluster’s lowercase DNS name.",
    }
  }
  const namespaces = config["namespaces"]
  if (
    namespaces !== undefined &&
    (!Array.isArray(namespaces) ||
      !namespaces.every(
        (ns) => typeof ns === "string" && kubernetesNamespace.test(ns),
      ))
  ) {
    return {
      error: "Set namespaces to a list of valid Kubernetes namespace names.",
    }
  }
  return {
    scope: create(KubernetesScopeSchema, {
      clusterName,
      namespaces: namespaces ?? [],
    }),
  }
}

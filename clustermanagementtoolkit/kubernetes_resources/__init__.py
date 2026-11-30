# vim: ts=4 filetype=python expandtab shiftwidth=4 softtabstop=4 syntax=python
# Requires: python3 (>= 3.11)
#
# Copyright the Cluster Management Toolkit for Kubernetes contributors.
# SPDX-License-Identifier: MIT

"""
List of Kubernetes resources known by CMT.
"""

from typing import Any

# pylint: disable=too-many-lines

# A dict of all K8s resources we have some knowledge about
kubernetes_resources: dict[tuple[str, str], dict[str, list[str] | str | bool]] = {
    # core API
    # ComponentStatus is deprecated
    ("ComponentStatus", ""): {
        "api_paths": ["api/v1/"],
        "api": "componentstatuses",
    },
    ("ConfigMap", ""): {
        "api_paths": ["api/v1/"],
        "api": "configmaps",
    },
    ("Endpoints", ""): {
        "api_paths": ["api/v1/"],
        "api": "endpoints",
    },
    ("Event", ""): {
        "api_paths": ["api/v1/"],
        "api": "events",
    },
    ("LimitRange", ""): {
        "api_paths": ["api/v1/"],
        "api": "limitranges",
    },
    ("Namespace", ""): {
        "api_paths": ["api/v1/"],
        "api": "namespaces",
        "namespaced": False,
    },
    ("Node", ""): {
        "api_paths": ["api/v1/"],
        "api": "nodes",
        "namespaced": False,
    },
    ("PersistentVolume", ""): {
        "api_paths": ["api/v1/"],
        "api": "persistentvolumes",
        "namespaced": False,
    },
    ("PersistentVolumeClaim", ""): {
        "api_paths": ["api/v1/"],
        "api": "persistentvolumeclaims",
    },
    ("Pod", ""): {
        "api_paths": ["api/v1/"],
        "api": "pods",
    },
    ("PodTemplate", ""): {
        "api_paths": ["api/v1/"],
        "api": "podtemplates",
    },
    ("ReplicationController", ""): {
        "api_paths": ["api/v1/"],
        "api": "replicationcontrollers",
    },
    ("ResourceQuota", ""): {
        "api_paths": ["api/v1/"],
        "api": "resourcequotas",
    },
    ("Secret", ""): {
        "api_paths": ["api/v1/"],
        "api": "secrets",
    },
    ("Service", ""): {
        "api_paths": ["api/v1/"],
        "api": "services",
    },
    ("ServiceAccount", ""): {
        "api_paths": ["api/v1/"],
        "api": "serviceaccounts",
    },

    # core APIs with group
    # apps
    ("ControllerRevision", "apps"): {
        "api_paths": ["apis/apps/v1/"],
        "api": "controllerrevisions",
    },
    ("DaemonSet", "apps"): {
        "api_paths": ["apis/apps/v1/"],
        "api": "daemonsets",
    },
    ("Deployment", "apps"): {
        "api_paths": ["apis/apps/v1/"],
        "api": "deployments",
    },
    ("ReplicaSet", "apps"): {
        "api_paths": ["apis/apps/v1/"],
        "api": "replicasets",
    },
    ("StatefulSet", "apps"): {
        "api_paths": ["apis/apps/v1/"],
        "api": "statefulsets",
    },
    # autoscaling
    ("HorizontalPodAutoscaler", "autoscaling"): {
        "api_paths": ["apis/autoscaling/v2/",
                      "apis/autoscaling/v2beta2/",
                      "apis/autoscaling/v1/"],
        "api": "horizontalpodautoscalers",
    },
    # batch
    ("CronJob", "batch"): {
        "api_paths": ["apis/batch/v1/", "apis/batch/v1beta1/"],
        "api": "cronjobs",
    },
    ("Job", "batch"): {
        "api_paths": ["apis/batch/v1/", "apis/batch/v1beta1/"],
        "api": "jobs",
    },
    # policy
    ("PodDisruptionBudget", "policy"): {
        "api_paths": ["apis/policy/v1/",
                      "apis/policy/v1beta1/"],
        "api": "poddisruptionbudgets",
    },
    ("PodSecurityPolicy", "policy"): {
        "api_paths": ["apis/policy/v1beta1/"],
        "api": "podsecuritypolicies",
        "namespaced": False,
        "deprecated": "v1.21",
        "unavailable": "v1.25",
    },

    # k8s APIs
    # aadpodidentity.k8s.io
    ("AzureIdentity", "aadpodidentity.k8s.io"): {
        "api_paths": ["apis/aadpodidentity.k8s.io/v1/"],
        "api": "azureidentities",
    },
    ("AzureIdentityBinding", "aadpodidentity.k8s.io"): {
        "api_paths": ["apis/aadpodidentity.k8s.io/v1/"],
        "api": "azureidentitybindings",
    },
    ("AzurePodIdentityException", "aadpodidentity.k8s.io"): {
        "api_paths": ["apis/aadpodidentity.k8s.io/v1/"],
        "api": "azurepodidentityexceptions",
    },
    # admissionregistration.k8s.io
    ("MutatingAdmissionPolicy", "admissionregistration.k8s.io"): {
        "api_paths": ["apis/admissionregistration.k8s.io/v1/",
                      "apis/admissionregistration.k8s.io/v1alpha1/"],
        "api": "mutatingadmissionpolicies",
        "namespaced": False,
    },
    ("MutatingAdmissionPolicyBinding", "admissionregistration.k8s.io"): {
        "api_paths": ["apis/admissionregistration.k8s.io/v1/",
                      "apis/admissionregistration.k8s.io/v1alpha1/"],
        "api": "mutatingadmissionpolicybindings",
        "namespaced": False,
    },
    ("MutatingWebhookConfiguration", "admissionregistration.k8s.io"): {
        "api_paths": ["apis/admissionregistration.k8s.io/v1/",
                      "apis/admissionregistration.k8s.io/v1beta1/"],
        "api": "mutatingwebhookconfigurations",
        "namespaced": False,
    },
    ("ValidatingAdmissionPolicy", "admissionregistration.k8s.io"): {
        "api_paths": ["apis/admissionregistration.k8s.io/v1/",
                      "apis/admissionregistration.k8s.io/v1beta1/"],
        "api": "validatingadmissionpolicies",
        "namespaced": False,
    },
    ("ValidatingAdmissionPolicyBinding", "admissionregistration.k8s.io"): {
        "api_paths": ["apis/admissionregistration.k8s.io/v1/",
                      "apis/admissionregistration.k8s.io/v1beta1/"],
        "api": "validatingadmissionpolicybindings",
        "namespaced": False,
    },
    ("ValidatingWebhookConfiguration", "admissionregistration.k8s.io"): {
        "api_paths": ["apis/admissionregistration.k8s.io/v1/",
                      "apis/admissionregistration.k8s.io/v1beta1/"],
        "api": "validatingwebhookconfigurations",
        "namespaced": False,
    },
    # apiextensions.k8s.io
    ("CustomResourceDefinition", "apiextensions.k8s.io"): {
        "api_paths": ["apis/apiextensions.k8s.io/v1/",
                      "apis/apiextensions.k8s.io/v1beta1/"],
        "api": "customresourcedefinitions",
        "namespaced": False,
    },
    # apiregistration.k8s.io
    ("APIService", "apiregistration.k8s.io"): {
        "api_paths": ["apis/apiregistration.k8s.io/v1/"],
        "api": "apiservices",
        "namespaced": False,
    },
    # app.k8s.io
    ("Application", "app.k8s.io"): {
        "api_paths": ["apis/app.k8s.io/v1beta1/"],
        "api": "applications",
    },
    # autoscaling.k8s.io
    ("VerticalPodAutoscaler", "autoscaling.k8s.io"): {
        "api_paths": ["apis/autoscaling.k8s.io/v1/"],
        "api": "verticalpodautoscalers",
    },
    ("VerticalPodAutoscalerCheckpoint", "autoscaling.k8s.io"): {
        "api_paths": ["apis/autoscaling.k8s.io/v1/"],
        "api": "verticalpodautoscalercheckpoints",
    },
    # certificates.k8s.io
    ("CertificateSigningRequest", "certificates.k8s.io"): {
        "api_paths": ["apis/certificates.k8s.io/v1/"],
        "api": "certificatesigningrequests",
        "namespaced": False,
    },
    ("ClusterTrustBundle", "certificates.k8s.io"): {
        "api_paths": ["apis/certificates.k8s.io/v1/",
                      "apis/certificates.k8s.io/v1alpha1/"],
        "api": "clustertrustbundles",
        "namespaced": False,
    },
    ("PodCertificateRequest", "certificates.k8s.io"): {
        "api_paths": ["apis/certificates.k8s.io/v1/"],
        "api": "podcertificaterequests",
    },
    # coordination.k8s.io
    ("Lease", "coordination.k8s.io"): {
        "api_paths": ["apis/coordination.k8s.io/v1/"],
        "api": "leases",
    },
    ("LeaseCandidate", "coordination.k8s.io"): {
        "api_paths": ["apis/coordination.k8s.io/v1beta1/"],
        "api": "leasecandidates",
    },
    # discovery.k8s.io
    ("EndpointSlice", "discovery.k8s.io"): {
        "api_paths": ["apis/discovery.k8s.io/v1/",
                      "apis/discovery.k8s.io/v1beta1/"],
        "api": "endpointslices",
    },
    # events.k8s.io
    ("Event", "events.k8s.io"): {
        "api_paths": ["apis/events.k8s.io/v1/"],
        "api": "events",
    },
    # fileintegrity.openshift.io
    ("FileIntegrity", "fileintegrity.openshift.io"): {
        "api_paths": ["apis/fileintegrity.openshift.io/v1alpha1/"],
        "api": "fileintegrities",
    },
    ("FileIntegrityNodeStatus", "fileintegrity.openshift.io"): {
        "api_paths": ["apis/fileintegrity.openshift.io/v1alpha1/"],
        "api": "fileintegritynodestatuses",
    },
    # filerestore.kubevirt.io
    ("FileRestoreOperator", "filerestore.kubevirt.io"): {
        "api_paths": ["apis/filerestore.kubevirt.io/v1alpha1/"],
        "api": "filerestoreoperators",
    },
    ("VirtualMachineFileRestore", "filerestore.kubevirt.io"): {
        "api_paths": ["apis/filerestore.kubevirt.io/v1alpha1/"],
        "api": "virtualmachinefilerestores",
    },
    # flowcontrol.apiserver.k8s.io
    ("FlowSchema", "flowcontrol.apiserver.k8s.io"): {
        "api_paths": ["apis/flowcontrol.apiserver.k8s.io/v1/",
                      "apis/flowcontrol.apiserver.k8s.io/v1beta3/",
                      "apis/flowcontrol.apiserver.k8s.io/v1beta2/",
                      "apis/flowcontrol.apiserver.k8s.io/v1beta1/"],
        "api": "flowschemas",
        "namespaced": False,
    },
    ("PriorityLevelConfiguration", "flowcontrol.apiserver.k8s.io"): {
        "api_paths": ["apis/flowcontrol.apiserver.k8s.io/v1/",
                      "apis/flowcontrol.apiserver.k8s.io/v1beta3/",
                      "apis/flowcontrol.apiserver.k8s.io/v1beta2/",
                      "apis/flowcontrol.apiserver.k8s.io/v1beta1/"],
        "api": "prioritylevelconfigurations",
        "namespaced": False,
    },
    # gateway.networking.k8s.io
    ("BackendLBPolicy", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/"],
        "api": "backendlbpolicies",
    },
    ("BackendTLSPolicy", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/"],
        "api": "backendtlspolicies",
    },
    ("GatewayClass", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/",
                      "apis/gateway.networking.k8s.io/v1beta1/"],
        "api": "gatewayclasses",
        "namespaced": False,
    },
    ("Gateway", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/",
                      "apis/gateway.networking.k8s.io/v1beta1/"],
        "api": "gateways",
    },
    ("GRPCRoute", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/"],
        "api": "grpcroutes",
    },
    ("HTTPRoute", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/",
                      "apis/gateway.networking.k8s.io/v1beta1/"],
        "api": "httproutes",
    },
    ("ListenerSet", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/"],
        "api": "listenersets",
    },
    ("ReferenceGrant", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/",
                      "apis/gateway.networking.k8s.io/v1beta1/"],
        "api": "referencegrants",
    },
    ("TCPRoute", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/",
                      "apis/gateway.networking.k8s.io/v1alpha2/"],
        "api": "tcproutes",
    },
    ("TLSRoute", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/"],
        "api": "tlsroutes",
    },
    ("UDPRoute", "gateway.networking.k8s.io"): {
        "api_paths": ["apis/gateway.networking.k8s.io/v1/",
                      "apis/gateway.networking.k8s.io/v1alpha2/"],
        "api": "udproutes",
    },
    ("XTelemetryPolicy", "gateway.networking.x-k8s.io"): {
        "api_paths": ["apis/gateway.networking.x-k8s.io/v1alpha1/"],
        "api": "xtelemetrypolicies",
    },
    # groupsnapshot.storage.k8s.io
    ("VolumeGroupSnapshotClass", "groupsnapshot.storage.k8s.io"): {
        "api_paths": ["apis/groupsnapshot.storage.k8s.io/v1/",
                      "apis/groupsnapshot.storage.k8s.io/v1beta2/",
                      "apis/groupsnapshot.storage.k8s.io/v1beta1/"],
        "api": "volumegroupsnapshotclasses",
        "namespaced": False,
    },
    ("VolumeGroupSnapshotContent", "groupsnapshot.storage.k8s.io"): {
        "api_paths": ["apis/groupsnapshot.storage.k8s.io/v1/",
                      "apis/groupsnapshot.storage.k8s.io/v1beta2/",
                      "apis/groupsnapshot.storage.k8s.io/v1beta1/"],
        "api": "volumegroupsnapshotcontents",
        "namespaced": False,
    },
    ("VolumeGroupSnapshot", "groupsnapshot.storage.k8s.io"): {
        "api_paths": ["apis/groupsnapshot.storage.k8s.io/v1/",
                      "apis/groupsnapshot.storage.k8s.io/v1beta2/",
                      "apis/groupsnapshot.storage.k8s.io/v1beta1/"],
        "api": "volumegroupsnapshots",
    },
    # inference.networking.k8s.io
    ("InferencePool", "inference.networking.k8s.io"): {
        "api_paths": ["apis/inference.networking.k8s.io/v1/"],
        "api": "inferencepools",
    },
    # internal.apiserver.k8s.io
    ("StorageVersion", "internal.apiserver.k8s.io"): {
        "api_paths": ["apis/internal.apiserver.k8s.io/v1alpha1/"],
        "api": "storageversions",
        "namespaced": False,
    },
    # lifecycle.k8s.io
    ("EvictionRequest", "lifecycle.k8s.io"): {
        "api_paths": ["apis/lifecycle.k8s.io/v1alpha1/"],
        "api": "evictionrequests",
    },
    ("Eviction", "lifecycle.k8s.io"): {
        "api_paths": ["apis/lifecycle.k8s.io/v1alpha1/"],
        "api": "evictions",
    },
    # metacontroller.k8s.io
    ("CompositeController", "metacontroller.k8s.io"): {
        "api_paths": ["apis/metacontroller.k8s.io/v1alpha1/"],
        "api": "compositecontrollers",
        "namespaced": False,
    },
    ("ControllerRevision", "metacontroller.k8s.io"): {
        # => "apps" ?
        "api_paths": ["apis/metacontroller.k8s.io/v1alpha1/"],
        "api": "controllerrevisions",
    },
    ("DecoratorController", "metacontroller.k8s.io"): {
        "api_paths": ["apis/metacontroller.k8s.io/v1alpha1/"],
        "api": "decoratorcontrollers",
        "namespaced": False,
    },
    # metrics.k8s.io
    ("NodeMetrics", "metrics.k8s.io"): {
        "api_paths": ["apis/metrics.k8s.io/v1beta1/"],
        "api": "nodes",
        "namespaced": False,
    },
    ("PodMetrics", "metrics.k8s.io"): {
        "api_paths": ["apis/metrics.k8s.io/v1beta1/"],
        "api": "pods",
    },
    # migration.k8s.io
    ("StorageState", "migration.k8s.io"): {
        "api_paths": ["apis/migration.k8s.io/v1alpha1/"],
        "api": "storagestates",
        "namespaced": False,
    },
    ("StorageVersionMigration", "migration.k8s.io"): {
        "api_paths": ["apis/migration.k8s.io/v1alpha1/"],
        "api": "storageversionmigrations",
        "namespaced": False,
    },
    # networking.k8s.io
    ("ClusterCIDR", "networking.k8s.io"): {
        "api_paths": ["apis/networking.k8s.io/v1beta1/",
                      "apis/networking.k8s.io/v1alpha1/"],
        "api": "clustercidrs",
        "namespaced": False,
    },
    ("IPAddress", "networking.k8s.io"): {
        "api_paths": ["apis/networking.k8s.io/v1/",
                      "apis/networking.k8s.io/v1beta1/"],
        "api": "ipaddresses",
        "namespaced": False,
    },
    ("Ingress", "networking.k8s.io"): {
        "api_paths": ["apis/networking.k8s.io/v1/",
                      "apis/networking.k8s.io/v1beta1/"],
        "api": "ingresses",
    },
    ("IngressClass", "networking.k8s.io"): {
        "api_paths": ["apis/networking.k8s.io/v1/",
                      "apis/networking.k8s.io/v1beta1/"],
        "api": "ingressclasses",
        "namespaced": False,
    },
    ("NetworkPolicy", "networking.k8s.io"): {
        "api_paths": ["apis/networking.k8s.io/v1/",
                      "apis/networking.k8s.io/v1beta1/"],
        "api": "networkpolicies",
    },
    ("ServiceCIDR", "networking.k8s.io"): {
        "api_paths": ["apis/networking.k8s.io/v1/",
                      "apis/networking.k8s.io/v1beta1/"],
        "api": "servicecidrs",
        "namespaced": False,
    },
    # node.k8s.io
    ("RuntimeClass", "node.k8s.io"): {
        "api_paths": ["apis/node.k8s.io/v1/",
                      "apis/node.k8s.io/v1beta1/"],
        "api": "runtimeclasses",
        "namespaced": False,
    },
    # policy.networking.k8s.io
    ("AdminNetworkPolicy", "policy.networking.k8s.io"): {
        "api_paths": ["apis/policy.networking.k8s.io/v1alpha1/"],
        "api": "adminnetworkpolicies",
        "namespaced": False,
    },
    ("BaselineAdminNetworkPolicy", "policy.networking.k8s.io"): {
        "api_paths": ["apis/policy.networking.k8s.io/v1alpha1/"],
        "api": "baselineadminnetworkpolicies",
        "namespaced": False,
    },
    ("ClusterNetworkPolicy", "policy.networking.k8s.io"): {
        "api_paths": ["apis/policy.networking.k8s.io/v1alpha2/"],
        "api": "clusternetworkpolicies",
        "namespaced": False,
    },
    # rbac.authorization.k8s.io
    ("ClusterRole", "rbac.authorization.k8s.io"): {
        "api_paths": ["apis/rbac.authorization.k8s.io/v1/"],
        "api": "clusterroles",
        "namespaced": False,
    },
    ("ClusterRoleBinding", "rbac.authorization.k8s.io"): {
        "api_paths": ["apis/rbac.authorization.k8s.io/v1/"],
        "api": "clusterrolebindings",
        "namespaced": False,
    },
    ("Role", "rbac.authorization.k8s.io"): {
        "api_paths": ["apis/rbac.authorization.k8s.io/v1/"],
        "api": "roles",
    },
    ("RoleBinding", "rbac.authorization.k8s.io"): {
        "api_paths": ["apis/rbac.authorization.k8s.io/v1/"],
        "api": "rolebindings",
    },
    # resource.k8s.io
    ("DeviceClass", "resource.k8s.io"): {
        "api_paths": ["apis/resource.k8s.io/v1/",
                      "apis/resource.k8s.io/v1beta2/",
                      "apis/resource.k8s.io/v1beta1/"],
        "api": "deviceclasses",
        "namespaced": False,
    },
    ("DeviceTaintRule", "resource.k8s.io"): {
        "api_paths": ["apis/resource.k8s.io/v1/",
                      "apis/resource.k8s.io/v1beta2/"],
        "api": "devicetaintrules",
        "namespaced": False,
    },
    ("ResourceClaim", "resource.k8s.io"): {
        "api_paths": ["apis/resource.k8s.io/v1/",
                      "apis/resource.k8s.io/v1beta2/",
                      "apis/resource.k8s.io/v1beta1/"],
        "api": "resourceclaims",
    },
    ("ResourceClaimTemplate", "resource.k8s.io"): {
        "api_paths": ["apis/resource.k8s.io/v1/",
                      "apis/resource.k8s.io/v1beta2/",
                      "apis/resource.k8s.io/v1beta1/"],
        "api": "resourceclaimtemplates",
    },
    ("ResourcePoolStatusRequest", "resource.k8s.io"): {
        "api_paths": ["apis/resource.k8s.io/v1alpha3/"],
        "api": "resourcepoolstatusrequests",
        "namespaced": False,
    },
    ("ResourceSlice", "resource.k8s.io"): {
        "api_paths": ["apis/resource.k8s.io/v1/",
                      "apis/resource.k8s.io/v1beta2/",
                      "apis/resource.k8s.io/v1beta1/"],
        "api": "resourceslices",
        "namespaced": False,
    },
    # scheduling.k8s.io
    ("CompositePodGroup", "scheduling.k8s.io"): {
        "api_paths": ["apis/scheduling.k8s.io/v1beta1/",
                      "apis/scheduling.k8s.io/v1alpha3/"],
        "api": "compositepodgroups",
    },
    ("PodGroup", "scheduling.k8s.io"): {
        "api_paths": ["apis/scheduling.k8s.io/v1beta1/",
                      "apis/scheduling.k8s.io/v1alpha3/",
                      "apis/scheduling.k8s.io/v1alpha2/"],
        "api": "podgroups",
    },
    ("PriorityClass", "scheduling.k8s.io"): {
        "api_paths": ["apis/scheduling.k8s.io/v1/"],
        "api": "priorityclasses",
        "namespaced": False,
    },
    ("Workload", "scheduling.k8s.io"): {
        "api_paths": ["apis/scheduling.k8s.io/v1beta1/",
                      "apis/scheduling.k8s.io/v1alpha3/",
                      "apis/scheduling.k8s.io/v1alpha2/"],
        "api": "workloads",
    },
    # scheduling.sigs.k8s.io
    ("ElasticQuota", "scheduling.sigs.k8s.io"): {
        "api_paths": ["apis/scheduling.sigs.k8s.io/v1alpha1/"],
        "api": "elasticquotas",
    },
    ("PodGroup", "scheduling.sigs.k8s.io"): {
        "api_paths": ["apis/scheduling.sigs.k8s.io/v1alpha1/"],
        "api": "podgroups",
    },
    # snapshot.storage.k8s.io
    ("VolumeSnapshot", "snapshot.storage.k8s.io"): {
        "api_paths": ["apis/snapshot.storage.k8s.io/v1/",
                      "apis/snapshot.storage.k8s.io/v1beta1/"],
        "api": "volumesnapshots",
    },
    ("VolumeSnapshotClass", "snapshot.storage.k8s.io"): {
        "api_paths": ["apis/snapshot.storage.k8s.io/v1/",
                      "apis/snapshot.storage.k8s.io/v1beta1/"],
        "api": "volumesnapshotclasses",
        "namespaced": False,
    },
    ("VolumeSnapshotContent", "snapshot.storage.k8s.io"): {
        "api_paths": ["apis/snapshot.storage.k8s.io/v1/",
                      "apis/snapshot.storage.k8s.io/v1beta1/"],
        "api": "volumesnapshotcontents",
        "namespaced": False,
    },
    # sparkoperator.k8s.io
    ("ScheduledSparkApplication", "sparkoperator.k8s.io"): {
        "api_paths": ["apis/sparkoperator.k8s.io/v1beta2/"],
        "api": "scheduledsparkapplications",
    },
    ("SparkApplication", "sparkoperator.k8s.io"): {
        "api_paths": ["apis/sparkoperator.k8s.io/v1beta2/"],
        "api": "sparkapplications",
    },
    ("SparkConnect", "sparkoperator.k8s.io"): {
        "api_paths": ["apis/sparkoperator.k8s.io/v1alpha1/"],
        "api": "sparkconnects",
    },
    # storage.k8s.io
    ("CSIDriver", "storage.k8s.io"): {
        "api_paths": ["apis/storage.k8s.io/v1/"],
        "api": "csidrivers",
        "namespaced": False,
    },
    ("CSINode", "storage.k8s.io"): {
        "api_paths": ["apis/storage.k8s.io/v1/"],
        "api": "csinodes",
        "namespaced": False,
    },
    ("CSIStorageCapacity", "storage.k8s.io"): {
        "api_paths": ["apis/storage.k8s.io/v1/",
                      "apis/storage.k8s.io/v1beta1/"],
        "api": "csistoragecapacities",
    },
    ("StorageClass", "storage.k8s.io"): {
        "api_paths": ["apis/storage.k8s.io/v1/"],
        "api": "storageclasses",
        "namespaced": False,
    },
    ("VolumeAttachment", "storage.k8s.io"): {
        "api_paths": ["apis/storage.k8s.io/v1/"],
        "api": "volumeattachments",
        "namespaced": False,
    },
    ("VolumeAttributesClass", "storage.k8s.io"): {
        "api_paths": ["apis/storage.k8s.io/v1/",
                      "apis/storage.k8s.io/v1beta1/"],
        "api": "volumeattributesclasses",
        "namespaced": False,
    },
    # storage.virtualization.deckhouse.io
    ("StorageProfile", "storage.virtualization.deckhouse.io"): {
        "api_paths": ["apis/storage.virtualization.deckhouse.io/v1alpha1/"],
        "api": "storageprofiles",
        "namespaced": False,
    },
    # storagemigration.k8s.io
    ("StorageVersionMigration", "storagemigration.k8s.io"): {
        "api_paths": ["apis/storagemigration.k8s.io/v1/"],
        "api": "storageversionmigrations",
        "namespaced": False,
    },
    # topology.node.k8s.io
    ("NodeResourceTopology", "topology.node.k8s.io"): {
        "api_paths": ["apis/topology.node.k8s.io/v1alpha2/",
                      "apis/topology.node.k8s.io/v1alpha1/"],
        "api": "noderesourcetopologies",
        "namespaced": False,
    },

    # x-k8s APIs
    # addons.cluster.x-k8s.io
    ("ClusterResourceSetBinding", "addons.cluster.x-k8s.io"): {
        "api_paths": ["apis/addons.cluster.x-k8s.io/v1beta2/",
                      "apis/addons.cluster.x-k8s.io/v1beta1/"],
        "api": "clusterresourcesetbindings",
    },
    ("ClusterResourceSet", "addons.cluster.x-k8s.io"): {
        "api_paths": ["apis/addons.cluster.x-k8s.io/v1beta2/",
                      "apis/addons.cluster.x-k8s.io/v1beta1/"],
        "api": "clusterresourcesets",
    },
    # bootstrap.cluster.x-k8s.io
    ("EKSConfig", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta2/"],
        "api": "eksconfigs",
    },
    ("EKSConfigTemplate", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta2/"],
        "api": "eksconfigtemplates",
    },
    ("GKEConfig", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "gkeconfigs",
    },
    ("GKEConfigTemplate", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "gkeconfigtemplates",
    },
    ("K0sControllerConfig", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "k0scontrollerconfigs",
    },
    ("K0sWorkerConfig", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "k0sworkerconfigs",
    },
    ("K0sWorkerConfigTemplate", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "k0sworkerconfigtemplates",
    },
    ("KubeadmConfig", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta2/",
                      "apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "kubeadmconfigs",
    },
    ("KubeadmConfigTemplate", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta2/",
                      "apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "kubeadmconfigtemplates",
    },
    ("RKE2Config", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "rke2configs",
    },
    ("RKE2ConfigTemplate", "bootstrap.cluster.x-k8s.io"): {
        "api_paths": ["apis/bootstrap.cluster.x-k8s.io/v1beta1/"],
        "api": "rke2configtemplates",
    },
    # cluster.x-k8s.io
    ("ClusterClass", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "clusterclasses",
    },
    ("Cluster", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "clusters",
    },
    ("MachineDeployment", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "machinedeployments",
    },
    ("MachineDrainRule", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "machinedrainrules",
    },
    ("MachineHealthCheck", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "machinehealthchecks",
    },
    ("MachinePool", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "machinepools",
    },
    ("Machine", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "machines",
    },
    ("MachineSet", "cluster.x-k8s.io"): {
        "api_paths": ["apis/cluster.x-k8s.io/v1beta2/",
                      "apis/cluster.x-k8s.io/v1beta1/"],
        "api": "machinesets",
    },
    # clusterctl.cluster.x-k8s.io
    ("Provider", "clusterctl.cluster.x-k8s.io"): {
        "api_paths": ["apis/clusterctl.cluster.x-k8s.io/v1alpha3/"],
        "api": "providers",
    },
    # controlplane.cluster.x-k8s.io
    ("AWSManagedControlPlane", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmanagedcontrolplanes",
    },
    ("AWSManagedControlPlaneTemplate", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmanagedcontrolplanetemplates",
    },
    ("K0sControlPlane", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "k0scontrolplanes",
    },
    ("K0sControlPlaneTemplate", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "k0scontrolplanetemplates",
    },
    ("K0smotronControlPlane", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "k0smotroncontrolplanes",
    },
    ("K0smotronControlPlaneTemplate", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "k0smotroncontrolplanetemplates",
    },
    ("KamajiControlPlane", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1alpha2/",
                      "apis/controlplane.cluster.x-k8s.io/v1alpha1/"],
        "api": "kamajicontrolplanes",
    },
    ("KamajiControlPlaneTemplate", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1alpha2/",
                      "apis/controlplane.cluster.x-k8s.io/v1alpha1/"],
        "api": "kamajicontrolplanetemplates",
    },
    ("KubeadmControlPlane", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta2/",
                      "apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "kubeadmcontrolplanes",
    },
    ("KubeadmControlPlaneTemplate", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta2/",
                      "apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "kubeadmcontrolplanetemplates",
    },
    ("RKE2ControlPlane", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "rke2controlplanes",
    },
    ("RKE2ControlPlaneTemplate", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta1/"],
        "api": "rke2controlplanetemplates",
    },
    ("ROSAControlPlane", "controlplane.cluster.x-k8s.io"): {
        "api_paths": ["apis/controlplane.cluster.x-k8s.io/v1beta2/"],
        "api": "rosacontrolplanes",
    },
    # disaggregatedset.x-k8s.io
    ("DisaggregatedSetRoleScaler", "disaggregatedset.x-k8s.io"): {
        "api_paths": ["apis/disaggregatedset.x-k8s.io/v1/"],
        "api": "disaggregatedsetrolescalers",
    },
    ("DisaggregatedSet", "disaggregatedset.x-k8s.io"): {
        "api_paths": ["apis/disaggregatedset.x-k8s.io/v1/"],
        "api": "disaggregatedsets",
    },
    # gateway.networking.x-k8s.io
    ("XBackend", "gateway.networking.x-k8s.io"): {
        "api_paths": ["apis/gateway.networking.x-k8s.io/v1alpha1/"],
        "api": "xbackends",
    },
    ("XBackendTrafficPolicy", "gateway.networking.x-k8s.io"): {
        "api_paths": ["apis/gateway.networking.x-k8s.io/v1alpha1/"],
        "api": "xbackendtrafficpolicies",
    },
    ("XListenerSet", "gateway.networking.x-k8s.io"): {
        "api_paths": ["apis/gateway.networking.x-k8s.io/v1alpha1/"],
        "api": "xlistenersets",
    },
    ("XMesh", "gateway.networking.x-k8s.io"): {
        "api_paths": ["apis/gateway.networking.x-k8s.io/v1alpha1/"],
        "api": "xmeshes",
        "namespaced": False,
    },
    # inference.networking.x-k8s.io
    ("InferenceModel", "inference.networking.x-k8s.io"): {
        "api_paths": ["apis/inference.networking.x-k8s.io/v1alpha2/"],
        "api": "inferencemodels",
    },
    ("InferenceModelRewrite", "inference.networking.x-k8s.io"): {
        "api_paths": ["apis/inference.networking.x-k8s.io/v1alpha2/"],
        "api": "inferencemodelrewrites",
    },
    ("InferenceObjective", "inference.networking.x-k8s.io"): {
        "api_paths": ["apis/inference.networking.x-k8s.io/v1alpha2/"],
        "api": "inferenceobjectives",
    },
    ("InferencePool", "inference.networking.x-k8s.io"): {
        "api_paths": ["apis/inference.networking.x-k8s.io/v1alpha2/"],
        "api": "inferencepools",
    },
    ("InferencePoolImport", "inference.networking.x-k8s.io"): {
        "api_paths": ["apis/inference.networking.x-k8s.io/v1alpha1/"],
        "api": "inferencepoolimports",
    },
    # infrastructure.cluster.x-k8s.io
    ("AWSClusterControllerIdentity", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsclustercontrolleridentities",
        "namespaced": False,
    },
    ("AWSClusterRoleIdentity", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsclusterroleidentities",
        "namespaced": False,
    },
    ("AWSCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsclusters",
    },
    ("AWSClusterStaticIdentity", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsclusterstaticidentities",
        "namespaced": False,
    },
    ("AWSClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsclustertemplates",
    },
    ("AWSFargateProfile", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsfargateprofiles",
    },
    ("AWSMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmachinepools",
    },
    ("AWSMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmachines",
    },
    ("AWSMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmachinetemplates",
    },
    ("AWSManagedCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmanagedclusters",
    },
    ("AWSManagedClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmanagedclustertemplates",
    },
    ("AWSManagedMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "awsmanagedmachinepools",
    },
    ("AzureASOManagedCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureasomanagedclusters",
    },
    ("AzureASOManagedClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureasomanagedclustertemplates",
    },
    ("AzureASOManagedControlPlane", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureasomanagedcontrolplanes",
    },
    ("AzureASOManagedControlPlaneTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureasomanagedcontrolplanetemplates",
    },
    ("AzureASOManagedMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureasomanagedmachinepools",
    },
    ("AzureASOManagedMachinePoolTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureasomanagedmachinepooltemplates",
    },
    ("AzureClusterIdentity", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureclusteridentities",
    },
    ("AzureCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureclusters",
    },
    ("AzureClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azureclustertemplates",
    },
    ("AzureMachinePoolMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremachinepoolmachines",
    },
    ("AzureMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremachinepools",
    },
    ("AzureMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremachines",
    },
    ("AzureMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremachinetemplates",
    },
    ("AzureManagedCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremanagedclusters",
    },
    ("AzureManagedClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremanagedclustertemplates",
    },
    ("AzureManagedControlPlane", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremanagedcontrolplanes",
    },
    ("AzureManagedMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremanagedmachinepools",
    },
    ("AzureManagedControlPlaneTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremanagedcontrolplanetemplates",
    },
    ("AzureManagedMachinePoolTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "azuremanagedmachinepooltemplates",
    },
    ("DeckhouseControlPlane", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "deckhousecontrolplanes",
    },
    ("DevCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "devclusters",
    },
    ("DevClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "devclustertemplates",
    },
    ("DevMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "devmachines",
    },
    ("DevMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "devmachinepools",
    },
    ("DevMachinePoolTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "devmachinepooltemplates",
    },
    ("DevMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "devmachinetemplates",
    },
    ("DockerCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "dockerclusters",
    },
    ("DockerClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "dockerclustertemplates",
    },
    ("DockerMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "dockermachinepools",
    },
    ("DockerMachinePoolTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "dockermachinepooltemplates",
    },
    ("DockerMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "dockermachines",
    },
    ("DockerMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "dockermachinetemplates",
    },
    ("GCPCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "gcpclusters",
    },
    ("GCPClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "gcpclustertemplates",
    },
    ("GCPMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "gcpmachines",
    },
    ("GCPMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "gcpmachinetemplates",
    },
    ("GCPManagedCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "gcpmanagedclusters",
    },
    ("GCPManagedControlPlane", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "gcpmanagedcontrolplanes",
    },
    ("GCPManagedMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "gcpmanagedmachinepools",
    },
    ("HarvesterCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "harvesterclusters",
    },
    ("HarvesterClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "harvesterclustertemplates",
    },
    ("HarvesterMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "harvestermachines",
    },
    ("HarvesterMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "harvestermachinetemplates",
    },
    ("IBMPowerVSCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmpowervsclusters",
    },
    ("IBMPowerVSClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmpowervsclustertemplates",
    },
    ("IBMPowerVSImage", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmpowervsimages",
    },
    ("IBMPowerVSMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmpowervsmachines",
    },
    ("IBMPowerVSMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmpowervsmachinetemplates",
    },
    ("IBMVPCCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmvpcclusters",
    },
    ("IBMVPCMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmvpcmachines",
    },
    ("IBMVPCMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "ibmvpcmachinetemplates",
    },
    ("KKCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "kkclusters",
    },
    ("KKMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "kkmachines",
    },
    ("KKMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "kkmachinetemplates",
    },
    ("KubevirtCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "kubevirtclusters",
    },
    ("KubevirtClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "kubevirtclustertemplates",
    },
    ("KubevirtMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "kubevirtmachines",
    },
    ("KubevirtMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "kubevirtmachinetemplates",
    },
    ("LXCCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "lxcclusters",
    },
    ("LXCClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "lxcclustertemplates",
    },
    ("LXCMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "lxcmachines",
    },
    ("LXCMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "lxcmachinetemplates",
    },
    ("Metal3Cluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3clusters",
    },
    ("Metal3ClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3clustertemplates",
    },
    ("Metal3DataClaim", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3dataclaims",
    },
    ("Metal3Data", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3datas",
    },
    ("Metal3DataTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3datatemplates",
    },
    ("Metal3Machine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3machines",
    },
    ("Metal3MachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3machinetemplates",
    },
    ("Metal3Remediation", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3remediations",
    },
    ("Metal3RemediationTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "metal3remediationtemplates",
    },
    ("ONECluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "oneclusters",
    },
    ("ONEMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "onemachines",
    },
    ("ONEMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "onemachinetemplates",
    },
    ("OpenStackCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/",
                      "apis/infrastructure.cluster.x-k8s.io/v1alpha4/"],
        "api": "openstackclusters",
    },
    ("OpenStackClusterIdentity", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "openstackclusteridentities",
        "namespaced": False,
    },
    ("OpenStackClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/",
                      "apis/infrastructure.cluster.x-k8s.io/v1alpha4/"],
        "api": "openstackclustertemplates",
    },
    ("OpenStackFloatingIPPool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "openstackfloatingippools",
    },
    ("OpenStackMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/",
                      "apis/infrastructure.cluster.x-k8s.io/v1alpha4/"],
        "api": "openstackmachines",
    },
    ("OpenStackMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/",
                      "apis/infrastructure.cluster.x-k8s.io/v1alpha4/"],
        "api": "openstackmachinetemplates",
    },
    ("OpenStackServer", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "openstackservers",
    },
    ("PooledRemoteMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "pooledremotemachines",
    },
    ("ProxmoxCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "proxmoxclusters",
    },
    ("ProxmoxClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "proxmoxclustertemplates",
    },
    ("ProxmoxMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "proxmoxmachines",
    },
    ("ProxmoxMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "proxmoxmachinetemplates",
    },
    ("RemoteCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "remoteclusters",
    },
    ("RemoteClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "remoteclustertemplates",
    },
    ("RemoteMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "remotemachines",
    },
    ("RemoteMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/",
                      "apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "remotemachinetemplates",
    },
    ("ROSACluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "rosaclusters",
    },
    ("ROSAMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "rosamachinepools",
    },
    ("ROSANetwork", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "rosanetworks",
    },
    ("ROSARoleConfig", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "rosaroleconfigs",
    },
    ("ScalewayCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "scalewayclusters",
    },
    ("ScalewayClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "scalewayclustertemplates",
    },
    ("ScalewayMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "scalewaymachines",
    },
    ("ScalewayMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "scalewaymachinetemplates",
    },
    ("ScalewayManagedCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "scalewaymanagedclusters",
    },
    ("ScalewayManagedControlPlane", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "scalewaymanagedcontrolplanes",
    },
    ("ScalewayManagedMachinePool", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha2/"],
        "api": "scalewaymanagedmachinepools",
    },
    ("StaticCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "staticclusters",
    },
    ("StaticMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "staticmachines",
    },
    ("StaticMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "staticmachinetemplates",
    },
    ("VCDCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "vcdclusters",
    },
    ("VCDClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "vcdclustertemplates",
    },
    ("VCDMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "vcdmachines",
    },
    ("VCDMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta2/"],
        "api": "vcdmachinetemplates",
    },
    ("VCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1alpha1/"],
        "api": "vclusters",
    },
    ("VirtinkCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "virtinkclusters",
    },
    ("VirtinkClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "virtinkclustertemplates",
    },
    ("VirtinkMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "virtinkmachines",
    },
    ("VirtinkMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "virtinkmachinetemplates",
    },
    ("VSphereClusterIdentity", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vsphereclusteridentities",
        "namespaced": False,
    },
    ("VSphereCluster", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vsphereclusters",
    },
    ("VSphereClusterTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vsphereclustertemplates",
    },
    ("VSphereDeploymentZone", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vspheredeploymentzones",
        "namespaced": False,
    },
    ("VSphereFailureDomain", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vspherefailuredomains",
        "namespaced": False,
    },
    ("VSphereMachine", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vspheremachines",
    },
    ("VSphereMachineTemplate", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vspheremachinetemplates",
    },
    ("VSphereVM", "infrastructure.cluster.x-k8s.io"): {
        "api_paths": ["apis/infrastructure.cluster.x-k8s.io/v1beta1/"],
        "api": "vspherevms",
    },
    # ipam.cluster.x-k8s.io
    ("GlobalInClusterIPPool", "ipam.cluster.x-k8s.io"): {
        "api_paths": ["apis/ipam.cluster.x-k8s.io/v1alpha2/"],
        "api": "globalinclusterippools",
        "namespaced": False,
    },
    ("InClusterIPPool", "ipam.cluster.x-k8s.io"): {
        "api_paths": ["apis/ipam.cluster.x-k8s.io/v1alpha2/"],
        "api": "inclusterippools",
    },
    ("InfobloxInstance", "ipam.cluster.x-k8s.io"): {
        "api_paths": ["apis/ipam.cluster.x-k8s.io/v1alpha1/"],
        "api": "infobloxinstances",
        "namespaced": False,
    },
    ("InfobloxIPPool", "ipam.cluster.x-k8s.io"): {
        "api_paths": ["apis/ipam.cluster.x-k8s.io/v1alpha1/"],
        "api": "infobloxippools",
    },
    ("IPAddress", "ipam.cluster.x-k8s.io"): {
        "api_paths": ["apis/ipam.cluster.x-k8s.io/v1beta2/",
                      "apis/ipam.cluster.x-k8s.io/v1beta1/"],
        "api": "ipaddresses",
    },
    ("IPAddressClaim", "ipam.cluster.x-k8s.io"): {
        "api_paths": ["apis/ipam.cluster.x-k8s.io/v1beta2/",
                      "apis/ipam.cluster.x-k8s.io/v1beta1/"],
        "api": "ipaddressclaims",
    },
    # jobset.x-k8s.io
    ("JobSet", "jobset.x-k8s.io"): {
        "api_paths": ["apis/jobset.x-k8s.io/v1alpha2/"],
        "api": "jobsets",
    },
    # kmm.sigs.x-k8s.io
    ("BootModuleConfig", "kmm.sigs.x-k8s.io"): {
        "api_paths": ["apis/kmm.sigs.x-k8s.io/v1beta1/"],
        "api": "bootmoduleconfigs",
    },
    ("Module", "kmm.sigs.x-k8s.io"): {
        "api_paths": ["apis/kmm.sigs.x-k8s.io/v1beta1/"],
        "api": "modules",
    },
    ("ModuleBuildSignConfig", "kmm.sigs.x-k8s.io"): {
        "api_paths": ["apis/kmm.sigs.x-k8s.io/v1beta1/"],
        "api": "modulebuildsignconfigs",
    },
    ("ModuleImagesConfig", "kmm.sigs.x-k8s.io"): {
        "api_paths": ["apis/kmm.sigs.x-k8s.io/v1beta1/"],
        "api": "moduleimagesconfigs",
    },
    ("NodeModulesConfig", "kmm.sigs.x-k8s.io"): {
        "api_paths": ["apis/kmm.sigs.x-k8s.io/v1beta1/"],
        "api": "nodemodulesconfigs",
        "namespaced": False,
    },
    ("PreflightValidation", "kmm.sigs.x-k8s.io"): {
        "api_paths": ["apis/kmm.sigs.x-k8s.io/v1beta2/",
                      "apis/kmm.sigs.x-k8s.io/v1beta1/"],
        "api": "preflightvalidations",
        "namespaced": False,
    },
    ("PreflightValidationOCP", "kmm.sigs.x-k8s.io"): {
        "api_paths": ["apis/kmm.sigs.x-k8s.io/v1beta2/",
                      "apis/kmm.sigs.x-k8s.io/v1beta1/"],
        "api": "preflightvalidationsocp",
        "namespaced": False,
    },
    # korrel8r.openshift.io
    ("Korrel8r", "korrel8r.openshift.io"): {
        "api_paths": ["apis/korrel8r.openshift.io/v1alpha1/"],
        "api": "korrel8rs",
    },
    # kueue.x-k8s.io
    ("AdmissionCheck", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "admissionchecks",
        "namespaced": False,
    },
    ("CapacityBufferConfig", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1alpha1/"],
        "api": "capacitybufferconfigs",
        "namespaced": False,
    },
    ("CapacityProvider", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1alpha1/"],
        "api": "capacityproviders",
        "namespaced": False,
    },
    ("ClusterQueue", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "clusterqueues",
        "namespaced": False,
    },
    ("Cohort", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "cohorts",
        "namespaced": False,
    },
    ("DynamicQuotaOrchestrator", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1alpha1/"],
        "api": "dynamicquotaorchestrators",
        "namespaced": False,
    },
    ("LocalQueue", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "localqueues",
    },
    ("MultiKueueCapacityProviderConfig", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1alpha1/"],
        "api": "multikueuecapacityproviderconfigs",
        "namespaced": False,
    },
    ("MultiKueueCluster", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "multikueueclusters",
        "namespaced": False,
    },
    ("MultiKueueConfig", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "multikueueconfigs",
        "namespaced": False,
    },
    ("PreemptionConfig", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1alpha1/"],
        "api": "preemptionconfigs",
        "namespaced": False,
    },
    ("PreemptionLimit", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1alpha1/"],
        "api": "preemptionlimits",
        "namespaced": False,
    },
    ("ProvisioningRequestConfig", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "provisioningrequestconfigs",
        "namespaced": False,
    },
    ("ResourceFlavor", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "resourceflavors",
        "namespaced": False,
    },
    ("Topology", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "topologies",
        "namespaced": False,
    },
    ("WorkloadPriorityClass", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "workloadpriorityclasses",
        "namespaced": False,
    },
    ("Workload", "kueue.x-k8s.io"): {
        "api_paths": ["apis/kueue.x-k8s.io/v1beta2/",
                      "apis/kueue.x-k8s.io/v1beta1/"],
        "api": "workloads",
    },
    # kwok.x-k8s.io
    ("Attach", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "attaches",
    },
    ("ClusterAttach", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "clusterattaches",
        "namespaced": False,
    },
    ("ClusterExec", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "clusterexecs",
        "namespaced": False,
    },
    ("ClusterLogs", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "clusterlogs",
        "namespaced": False,
    },
    ("ClusterPortForward", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "clusterportforwards",
        "namespaced": False,
    },
    ("ClusterResourceUsage", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "clusterresourceusages",
        "namespaced": False,
    },
    ("Exec", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "execs",
    },
    ("Logs", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "logs",
    },
    ("Metric", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "metrics",
        "namespaced": False,
    },
    ("PortForward", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "portforwards",
    },
    ("ResourceUsage", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "resourceusages",
    },
    ("Stage", "kwok.x-k8s.io"): {
        "api_paths": ["apis/kwok.x-k8s.io/v1alpha1/"],
        "api": "stages",
        "namespaced": False,
    },
    # leaderworkerset.x-k8s.io
    ("LeaderWorkerSet", "leaderworkerset.x-k8s.io"): {
        "api_paths": ["apis/leaderworkerset.x-k8s.io/v1/"],
        "api": "leaderworkersets",
    },
    # multicluster.x-k8s.io
    ("AppliedWork", "multicluster.x-k8s.io"): {
        "api_paths": ["apis/multicluster.x-k8s.io/v1alpha1/"],
        "api": "appliedworks",
        "namespaced": False,
    },
    ("ClusterProfile", "multicluster.x-k8s.io"): {
        "api_paths": ["apis/multicluster.x-k8s.io/v1alpha1/"],
        "api": "clusterprofiles",
    },
    ("PlacementDecision", "multicluster.x-k8s.io"): {
        "api_paths": ["apis/multicluster.x-k8s.io/v1alpha1/"],
        "api": "placementdecisions",
    },
    ("Work", "multicluster.x-k8s.io"): {
        "api_paths": ["apis/multicluster.x-k8s.io/v1alpha1/"],
        "api": "works",
    },
    # operation.cattle.io
    ("EncryptionKeyRotation", "operation.cattle.io"): {
        "api_paths": ["apis/operation.cattle.io/v1alpha1/"],
        "api": "encryptionkeyrotations",
    },
    ("ETCDSnapshotRestore", "operation.cattle.io"): {
        "api_paths": ["apis/operation.cattle.io/v1alpha1/"],
        "api": "etcdsnapshotrestores",
    },
    ("ETCDSnapshotSave", "operation.cattle.io"): {
        "api_paths": ["apis/operation.cattle.io/v1alpha1/"],
        "api": "etcdsnapshotsaves",
    },
    # operator.cluster.x-k8s.io
    ("AddonProvider", "operator.cluster.x-k8s.io"): {
        "api_paths": ["apis/operator.cluster.x-k8s.io/v1alpha2/"],
        "api": "addonproviders",
    },
    ("BootstrapProvider", "operator.cluster.x-k8s.io"): {
        "api_paths": ["apis/operator.cluster.x-k8s.io/v1alpha2/",
                      "apis/operator.cluster.x-k8s.io/v1alpha1/"],
        "api": "bootstrapproviders",
    },
    ("ControlPlaneProvider", "operator.cluster.x-k8s.io"): {
        "api_paths": ["apis/operator.cluster.x-k8s.io/v1alpha2/",
                      "apis/operator.cluster.x-k8s.io/v1alpha1/"],
        "api": "controlplaneproviders",
    },
    ("CoreProvider", "operator.cluster.x-k8s.io"): {
        "api_paths": ["apis/operator.cluster.x-k8s.io/v1alpha2/",
                      "apis/operator.cluster.x-k8s.io/v1alpha1/"],
        "api": "coreproviders",
    },
    ("InfrastructureProvider", "operator.cluster.x-k8s.io"): {
        "api_paths": ["apis/operator.cluster.x-k8s.io/v1alpha2/",
                      "apis/operator.cluster.x-k8s.io/v1alpha1/"],
        "api": "infrastructureproviders",
    },
    ("IPAMProvider", "operator.cluster.x-k8s.io"): {
        "api_paths": ["apis/operator.cluster.x-k8s.io/v1alpha2/"],
        "api": "ipamproviders",
    },
    ("RuntimeExtensionProvider", "operator.cluster.x-k8s.io"): {
        "api_paths": ["apis/operator.cluster.x-k8s.io/v1alpha2/"],
        "api": "runtimeextensionproviders",
    },
    # readiness.node.x-k8s.io
    ("NodeReadinessRule", "readiness.node.x-k8s.io"): {
        "api_paths": ["apis/readiness.node.x-k8s.io/v1alpha1/"],
        "api": "nodereadinessrules",
        "namespaced": False,
    },
    # runtime.cluster.x-k8s.io
    ("ExtensionConfig", "runtime.cluster.x-k8s.io"): {
        "api_paths": ["apis/runtime.cluster.x-k8s.io/v1beta2/",
                      "apis/runtime.cluster.x-k8s.io/v1alpha1/"],
        "api": "extensionconfigs",
        "namespaced": False,
    },
    # secrets-store.csi.x-k8s.io
    ("SecretProviderClass", "secrets-store.csi.x-k8s.io"): {
        "api_paths": ["apis/secrets-store.csi.x-k8s.io/v1/"],
        "api": "secretproviderclasses",
    },
    ("SecretProviderClassPodStatus", "secrets-store.csi.x-k8s.io"): {
        "api_paths": ["apis/secrets-store.csi.x-k8s.io/v1/"],
        "api": "secretproviderclasspodstatuses",
    },
    # security-profiles-operator.x-k8s.io
    ("AppArmorProfile", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1alpha1/"],
        "api": "apparmorprofiles",
        "namespaced": False,
    },
    ("ProfileBinding", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1alpha1/"],
        "api": "profilebindings",
    },
    ("ProfileRecording", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1alpha1/"],
        "api": "profilerecordings",
    },
    ("RawSelinuxProfile", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1alpha1/"],
        "api": "rawselinuxprofiles",
        "namespaced": False,
    },
    ("SecurityProfileNodeStatus", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1alpha1/"],
        "api": "securityprofilenodestatuses",
        "namespaced": False,
    },
    ("SecurityProfilesOperatorDaemon", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1alpha1/"],
        "api": "securityprofilesoperatordaemons",
    },
    ("SelinuxProfile", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1alpha2/"],
        "api": "selinuxprofiles",
        "namespaced": False,
    },
    ("SeccompProfile", "security-profiles-operator.x-k8s.io"): {
        "api_paths": ["apis/security-profiles-operator.x-k8s.io/v1/",
                      "apis/security-profiles-operator.x-k8s.io/v1beta1/"],
        "api": "seccompprofiles",
        "namespaced": False,
    },

    # Other APIs
    # aaq.kubevirt.io
    ("AAQ", "aaq.kubevirt.io"): {
        "api_paths": ["apis/aaq.kubevirt.io/v1alpha1/"],
        "api": "aaqs",
        "namespaced": False,
    },
    ("AAQJobQueueConfig", "aaq.kubevirt.io"): {
        "api_paths": ["apis/aaq.kubevirt.io/v1alpha1/"],
        "api": "aaqjobqueueconfigs",
    },
    ("ApplicationAwareAppliedClusterResourceQuota", "aaq.kubevirt.io"): {
        "api_paths": ["apis/aaq.kubevirt.io/v1alpha1/"],
        "api": "applicationawareappliedclusterresourcequotas",
    },
    ("ApplicationAwareClusterResourceQuota", "aaq.kubevirt.io"): {
        "api_paths": ["apis/aaq.kubevirt.io/v1alpha1/"],
        "api": "applicationawareclusterresourcequotas",
        "namespaced": False,
    },
    ("ApplicationAwareResourceQuota", "aaq.kubevirt.io"): {
        "api_paths": ["apis/aaq.kubevirt.io/v1alpha1/"],
        "api": "applicationawareresourcequotas",
    },
    # access.smi-spec.io
    ("TrafficTarget", "access.smi-spec.io"): {
        "api_paths": ["apis/access.smi-spec.io/v1alpha2/"],
        "api": "traffictargets",
    },
    # acme.cert-manager.io
    ("Challenge", "acme.cert-manager.io"): {
        "api_paths": ["apis/acme.cert-manager.io/v1/"],
        "api": "challenges",
    },
    ("Order", "acme.cert-manager.io"): {
        "api_paths": ["apis/acme.cert-manager.io/v1/"],
        "api": "orders",
    },
    # agent.k8s.elastic.co
    ("Agent", "agent.k8s.elastic.co"): {
        "api_paths": ["apis/agent.k8s.elastic.co/v1alpha1/"],
        "api": "agents",
    },
    # agentgateway.dev
    ("AgentgatewayBackend", "agentgateway.dev"): {
        "api_paths": ["apis/agentgateway.dev/v1alpha1/"],
        "api": "agentgatewaybackends",
    },
    ("AgentgatewayParameters", "agentgateway.dev"): {
        "api_paths": ["apis/agentgateway.dev/v1alpha1/"],
        "api": "agentgatewayparameters",
    },
    ("AgentgatewayPolicy", "agentgateway.dev"): {
        "api_paths": ["apis/agentgateway.dev/v1alpha1/"],
        "api": "agentgatewaypolicies",
    },
    # agents.kruise.io
    ("Checkpoint", "agents.kruise.io"): {
        "api_paths": ["apis/agents.kruise.io/v1alpha1/"],
        "api": "checkpoints",
    },
    ("SandboxClaim", "agents.kruise.io"): {
        "api_paths": ["apis/agents.kruise.io/v1alpha1/"],
        "api": "sandboxclaims",
    },
    ("Sandbox", "agents.kruise.io"): {
        "api_paths": ["apis/agents.kruise.io/v1alpha1/"],
        "api": "sandboxes",
    },
    ("SandboxSet", "agents.kruise.io"): {
        "api_paths": ["apis/agents.kruise.io/v1alpha1/"],
        "api": "sandboxsets",
    },
    ("SandboxTemplate", "agents.kruise.io"): {
        "api_paths": ["apis/agents.kruise.io/v1alpha1/"],
        "api": "sandboxtemplates",
    },
    ("SandboxUpdateOps", "agents.kruise.io"): {
        "api_paths": ["apis/agents.kruise.io/v1alpha1/"],
        "api": "sandboxupdateops",
    },
    # agones.dev
    ("Fleet", "agones.dev"): {
        "api_paths": ["apis/agones.dev/v1/"],
        "api": "fleets",
    },
    ("GameServer", "agones.dev"): {
        "api_paths": ["apis/agones.dev/v1/"],
        "api": "gameservers",
    },
    ("GameServerSet", "agones.dev"): {
        "api_paths": ["apis/agones.dev/v1/"],
        "api": "gameserversets",
    },
    # alerts.observability.deckhouse.io
    ("ClusterObservabilityAlert", "alerts.observability.deckhouse.io"): {
        "api_paths": ["apis/alerts.observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilityalerts",
        "namespaced": False,
    },
    ("ObservabilityAlert", "alerts.observability.deckhouse.io"): {
        "api_paths": ["apis/alerts.observability.deckhouse.io/v1alpha1/"],
        "api": "observabilityalerts",
    },
    # analysis.koordinator.sh
    ("Recommendation", "analysis.koordinator.sh"): {
        "api_paths": ["apis/analysis.koordinator.sh/v1alpha1/"],
        "api": "recommendations",
    },
    # ansible.deckhouse.io
    ("AnsibleRun", "ansible.deckhouse.io"): {
        "api_paths": ["apis/ansible.deckhouse.io/v1alpha1/"],
        "api": "ansibleruns",
    },
    ("AnsibleRunSchedule", "ansible.deckhouse.io"): {
        "api_paths": ["apis/ansible.deckhouse.io/v1alpha1/"],
        "api": "ansiblerunschedules",
    },
    # api.kagent.dev
    ("Agent", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "agents",
    },
    ("AgentTemplate", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "agenttemplates",
    },
    ("EgressPolicy", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "egresspolicies",
    },
    ("Harness", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "harnesses",
    },
    ("ModelConfig", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "modelconfigs",
    },
    ("ModelProviderConfig", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "modelproviderconfigs",
    },
    ("RemoteMCPServer", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "remotemcpservers",
    },
    ("SandboxTemplate", "api.kagent.dev"): {
        "api_paths": ["apis/api.kagent.dev/v1alpha3/"],
        "api": "sandboxtemplates",
    },
    # apiextensions.openshift.io
    ("CompatibilityRequirement", "apiextensions.openshift.io"): {
        "api_paths": ["apis/apiextensions.openshift.io/v1alpha1/"],
        "api": "compatibilityrequirements",
        "namespaced": False,
    },
    # apiserver.openshift.io
    ("APIRequestCount", "apiserver.openshift.io"): {
        "api_paths": ["apis/apiserver.openshift.io/v1/"],
        "api": "apirequestcounts",
        "namespaced": False,
    },
    # apm.k8s.elastic.co
    ("ApmServer", "apm.k8s.elastic.co"): {
        "api_paths": ["apis/apm.k8s.elastic.co/v1/"],
        "api": "apmservers",
    },
    # apps.3scale.net
    ("APIManagerBackup", "apps.3scale.net"): {
        "api_paths": ["apis/apps.3scale.net/v1alpha1/"],
        "api": "apimanagerbackups",
    },
    ("APIManagerRestore", "apps.3scale.net"): {
        "api_paths": ["apis/apps.3scale.net/v1alpha1/"],
        "api": "apimanagerrestores",
    },
    ("APIManager", "apps.3scale.net"): {
        "api_paths": ["apis/apps.3scale.net/v1alpha1/"],
        "api": "apimanagers",
    },
    # apps.kubeedge.io
    ("EdgeApplication", "apps.kubeedge.io"): {
        "api_paths": ["apis/apps.kubeedge.io/v1alpha1/"],
        "api": "edgeapplications",
    },
    ("NodeGroup", "apps.kubeedge.io"): {
        "api_paths": ["apis/apps.kubeedge.io/v1alpha1/"],
        "api": "nodegroups",
        "namespaced": False,
    },
    # apps.kruise.io
    ("AdvancedCronJob", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/",
                      "apis/apps.kruise.io/v1alpha1/"],
        "api": "advancedcronjobs",
    },
    ("BroadcastJob", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/",
                      "apis/apps.kruise.io/v1alpha1/"],
        "api": "broadcastjobs",
    },
    ("CloneSet", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "clonesets",
    },
    ("ContainerRecreateRequest", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "containerrecreaterequests",
    },
    ("DaemonSet", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/",
                      "apis/apps.kruise.io/v1alpha1/"],
        "api": "daemonsets",
    },
    ("EphemeralJob", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "ephemeraljobs",
    },
    ("ImageListPullJob", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/",
                      "apis/apps.kruise.io/v1alpha1/"],
        "api": "imagelistpulljobs",
    },
    ("ImagePullJob", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/",
                      "apis/apps.kruise.io/v1alpha1/"],
        "api": "imagepulljobs",
    },
    ("NodeImage", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/",
                      "apis/apps.kruise.io/v1alpha1/"],
        "api": "nodeimages",
        "namespaced": False,
    },
    ("NodePodProbe", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "nodepodprobes",
        "namespaced": False,
    },
    ("PersistentPodState", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "persistentpodstates",
    },
    ("PodProbeMarker", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "podprobemarkers",
    },
    ("ResourceDistribution", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "resourcedistributions",
        "namespaced": False,
    },
    ("SidecarSet", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/",
                      "apis/apps.kruise.io/v1alpha1/"],
        "api": "sidecarsets",
        "namespaced": False,
    },
    ("StatefulSet", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1beta1/"],
        "api": "statefulsets",
    },
    ("UnitedDeployment", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "uniteddeployments",
    },
    ("WorkloadSpread", "apps.kruise.io"): {
        "api_paths": ["apis/apps.kruise.io/v1alpha1/"],
        "api": "workloadspreads",
    },
    # apps.nvidia.com
    ("NemoCustomizer", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nemocustomizers",
    },
    ("NemoDatastore", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nemodatastores",
    },
    ("NemoEntitystore", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nemoentitystores",
    },
    ("NemoEvaluator", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nemoevaluators",
    },
    ("NemoGuardrail", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nemoguardrails",
    },
    ("NIMCache", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nimcaches",
    },
    ("NIMPipeline", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nimpipelines",
    },
    ("NIMService", "apps.nvidia.com"): {
        "api_paths": ["apis/apps.nvidia.com/v1alpha1/"],
        "api": "nimservices",
    },
    # apps.openshift.io
    ("DeploymentConfig", "apps.openshift.io"): {
        "api_paths": ["apis/apps.openshift.io/v1/"],
        "api": "deploymentconfigs",
    },
    # aquasecurity.github.io
    ("CISKubeBenchReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "ciskubebenchreports",
        "namespaced": False,
    },
    ("ClusterComplianceReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "clustercompliancereports",
        "namespaced": False,
    },
    ("ClusterConfigAuditReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "clusterconfigauditreports",
        "namespaced": False,
    },
    ("ClusterInfraAssessmentReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "clusterinfraassessmentreports",
        "namespaced": False,
    },
    ("ClusterRbacAssessmentReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "clusterrbacassessmentreports",
        "namespaced": False,
    },
    ("ClusterSbomReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "clustersbomreports",
        "namespaced": False,
    },
    ("ClusterVulnerabilityReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "clustervulnerabilityreports",
        "namespaced": False,
    },
    ("ConfigAuditReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "configauditreports",
    },
    ("ExposedSecretReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "exposedsecretreports",
    },
    ("InfraAssessmentReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "infraassessmentreports",
    },
    ("KubeHunterReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "kubehunterreports",
        "namespaced": False,
    },
    ("RbacAssessmentReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "rbacassessmentreports",
    },
    ("SbomReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "sbomreports",
    },
    ("VulnerabilityReport", "aquasecurity.github.io"): {
        "api_paths": ["apis/aquasecurity.github.io/v1alpha1/"],
        "api": "vulnerabilityreports",
    },
    # argoproj.io
    ("AnalysisRun", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "analysisruns",
    },
    ("AnalysisTemplate", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "analysistemplates",
    },
    ("Application", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "applications",
    },
    ("ApplicationSet", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "applicationsets",
    },
    ("AppProject", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "appprojects",
    },
    ("ArgoCDExport", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "argocdexports",
    },
    ("ArgoCD", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "argocds",
    },
    ("ClusterAnalysisTemplate", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "clusteranalysistemplates",
        "namespaced": False,
    },
    ("ClusterWorkflowTemplate", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "clusterworkflowtemplates",
    },
    ("CronWorkflow", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "cronworkflows",
    },
    ("Experiment", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "experiments",
    },
    ("Rollout", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "rollouts",
    },
    ("Workflow", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "workflows",
    },
    ("WorkflowArtifactGCTask", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "workflowartifactgctasks",
    },
    ("WorkflowEventBinding", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "workfloweventbindings",
    },
    ("WorkflowTaskResult", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "workflowtaskresults",
    },
    ("WorkflowTaskSet", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "workflowtasksets",
    },
    ("WorkflowTemplate", "argoproj.io"): {
        "api_paths": ["apis/argoproj.io/v1alpha1/"],
        "api": "workflowtemplates",
    },
    # ate.dev
    ("CSIDriverConfig", "ate.dev"): {
        "api_paths": ["apis/ate.dev/v1alpha1/"],
        "api": "csidriverconfigs",
        "namespaced": False,
    },
    ("SandboxConfig", "ate.dev"): {
        "api_paths": ["apis/ate.dev/v1alpha1/"],
        "api": "sandboxconfigs",
        "namespaced": False,
    },
    ("WorkerPool", "ate.dev"): {
        "api_paths": ["apis/ate.dev/v1alpha1/"],
        "api": "workerpools",
    },
    # auditlog.cattle.io
    ("AuditPolicy", "auditlog.cattle.io"): {
        "api_paths": ["apis/auditlog.cattle.io/v1/"],
        "api": "auditpolicies",
        "namespaced": False,
    },
    # auth.kio.kasten.io
    ("K10ClusterRoleBinding", "auth.kio.kasten.io"): {
        "api_paths": ["apis/auth.kio.kasten.io/v1alpha1/"],
        "api": "k10clusterrolebindings",
    },
    ("K10ClusterRole", "auth.kio.kasten.io"): {
        "api_paths": ["apis/auth.kio.kasten.io/v1alpha1/"],
        "api": "k10clusterroles",
    },
    # auth.openkube.io
    ("User", "auth.openkube.io"): {
        "api_paths": ["apis/auth.openkube.io/v1alpha1/"],
        "api": "users",
        "namespaced": False,
    },
    # authorization.openshift.io
    ("ClusterRole", "authorization.openshift.io"): {
        "api_paths": ["apis/authorization.openshift.io/v1/"],
        "api": "clusterroles",
        "namespaced": False,
    },
    ("ClusterRoleBinding", "authorization.openshift.io"): {
        "api_paths": ["apis/authorization.openshift.io/v1/"],
        "api": "clusterrolebindings",
        "namespaced": False,
    },
    ("Role", "authorization.openshift.io"): {
        "api_paths": ["apis/authorization.openshift.io/v1/"],
        "api": "roles",
    },
    ("RoleBinding", "authorization.openshift.io"): {
        "api_paths": ["apis/authorization.openshift.io/v1/"],
        "api": "rolebindings",
    },
    ("RoleBindingRestriction", "authorization.openshift.io"): {
        "api_paths": ["apis/authorization.openshift.io/v1/"],
        "api": "rolebindingrestrictions",
    },
    # autoops.k8s.elastic.co
    ("AutoOpsAgentPolicy", "autoops.k8s.elastic.co"): {
        "api_paths": ["apis/autoops.k8s.elastic.co/v1alpha1/"],
        "api": "autoopsagentpolicies",
    },
    # autopilot.k0sproject.io
    ("ControlNode", "autopilot.k0sproject.io"): {
        "api_paths": ["apis/autopilot.k0sproject.io/v1beta2/"],
        "api": "controlnodes",
        "namespaced": False,
    },
    ("Plan", "autopilot.k0sproject.io"): {
        "api_paths": ["apis/autopilot.k0sproject.io/v1beta2/"],
        "api": "plans",
        "namespaced": False,
    },
    ("UpdateConfig", "autopilot.k0sproject.io"): {
        "api_paths": ["apis/autopilot.k0sproject.io/v1beta2/"],
        "api": "updateconfigs",
        "namespaced": False,
    },
    # autoscaling.agones.dev
    ("FleetAutoscaler", "autoscaling.agones.dev"): {
        "api_paths": ["apis/autoscaling.agones.dev/v1/"],
        "api": "fleetautoscalers",
    },
    # autoscaling.k8s.elastic.co
    ("ElasticsearchAutoscaler", "autoscaling.k8s.elastic.co"): {
        "api_paths": ["apis/autoscaling.k8s.elastic.co/v1alpha1/"],
        "api": "elasticsearchautoscalers",
    },
    # autoscaling.openshift.io
    ("ClusterAutoscaler", "autoscaling.openshift.io"): {
        "api_paths": ["apis/autoscaling.openshift.io/v1/"],
        "api": "clusterautoscalers",
        "namespaced": False,
    },
    ("MachineAutoscaler", "autoscaling.openshift.io"): {
        "api_paths": ["apis/autoscaling.openshift.io/v1beta1/"],
        "api": "machineautoscalers",
    },
    # autoscaling.internal.knative.dev
    ("Metric", "autoscaling.internal.knative.dev"): {
        "api_paths": ["apis/autoscaling.internal.knative.dev/v1alpha1/"],
        "api": "metrics",
    },
    ("PodAutoscaler", "autoscaling.internal.knative.dev"): {
        "api_paths": ["apis/autoscaling.internal.knative.dev/v1alpha1/"],
        "api": "podautoscalers",
    },
    # backup.kubevirt.io
    ("VirtualMachineBackup", "backup.kubevirt.io"): {
        "api_paths": ["apis/backup.kubevirt.io/v1beta1/",
                      "apis/backup.kubevirt.io/v1alpha1/"],
        "api": "virtualmachinebackups",
    },
    ("VirtualMachineBackupTracker", "backup.kubevirt.io"): {
        "api_paths": ["apis/backup.kubevirt.io/v1beta1/",
                      "apis/backup.kubevirt.io/v1alpha1/"],
        "api": "virtualmachinebackuptrackers",
    },
    # batch.volcano.sh
    ("CronJob", "batch.volcano.sh"): {
        "api_paths": ["apis/batch.volcano.sh/v1alpha1/"],
        "api": "cronjobs",
    },
    ("Job", "batch.volcano.sh"): {
        "api_paths": ["apis/batch.volcano.sh/v1alpha1/"],
        "api": "jobs",
    },
    # beat.k8s.elastic.co
    ("Beat", "beat.k8s.elastic.co"): {
        "api_paths": ["apis/beat.k8s.elastic.co/v1beta1/"],
        "api": "beats",
    },
    # bitnami.com
    ("SealedSecret", "bitnami.com"): {
        "api_paths": ["apis/bitnami.com/v1alpha1/"],
        "api": "sealedsecrets",
    },
    # bmc.tinkerbell.org
    ("BaseboardManagement", "bmc.tinkerbell.org"): {
        "api_paths": ["apis/bmc.tinkerbell.org/v1alpha1/"],
        "api": "baseboardmanagements",
    },
    ("BMCTask", "bmc.tinkerbell.org"): {
        "api_paths": ["apis/bmc.tinkerbell.org/v1alpha1/"],
        "api": "bmctasks",
    },
    ("Job", "bmc.tinkerbell.org"): {
        "api_paths": ["apis/bmc.tinkerbell.org/v1alpha1/"],
        "api": "jobs",
    },
    ("Machine", "bmc.tinkerbell.org"): {
        "api_paths": ["apis/bmc.tinkerbell.org/v1alpha1/"],
        "api": "machines",
    },
    ("Task", "bmc.tinkerbell.org"): {
        "api_paths": ["apis/bmc.tinkerbell.org/v1alpha1/"],
        "api": "tasks",
    },
    # bus.volcano.sh
    ("Command", "bus.volcano.sh"): {
        "api_paths": ["apis/bus.volcano.sh/v1alpha1/"],
        "api": "commands",
    },
    # build.openshift.io
    ("BuildConfig", "build.openshift.io"): {
        "api_paths": ["apis/build.openshift.io/v1/"],
        "api": "buildconfigs",
    },
    ("Build", "build.openshift.io"): {
        "api_paths": ["apis/build.openshift.io/v1/"],
        "api": "builds",
    },
    # caching.internal.knative.dev
    ("Image", "caching.internal.knative.dev"): {
        "api_paths": ["apis/caching.internal.knative.dev/v1alpha1/"],
        "api": "images",
    },
    # capabilities.3scale.net
    ("Tenant", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1alpha1/"],
        "api": "tenants",
    },
    ("ActiveDoc", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "activedocs",
    },
    ("Backend", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "backends",
    },
    ("CustomPolicyDefinition", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "custompolicydefinitions",
    },
    ("DeveloperAccount", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "developeraccounts",
    },
    ("DeveloperUser", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "developerusers",
    },
    ("OpenAPI", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "openapis",
    },
    ("Product", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "products",
    },
    ("ProxyConfigPromote", "capabilities.3scale.net"): {
        "api_paths": ["apis/capabilities.3scale.net/v1beta1/"],
        "api": "proxyconfigpromotes",
    },
    # cassandra.datastax.com
    ("CassandraDatacenter", "cassandra.datastax.com"): {
        "api_paths": ["apis/cassandra.datastax.com/v1beta1/"],
        "api": "cassandradatacenters",
    },
    # cassandra.k8ssandra.io
    ("CassandraBackup", "cassandra.k8ssandra.io"): {
        "api_paths": ["apis/cassandra.k8ssandra.io/v1alpha1/"],
        "api": "cassandrabackups",
    },
    ("CassandraRestore", "cassandra.k8ssandra.io"): {
        "api_paths": ["apis/cassandra.k8ssandra.io/v1alpha1/"],
        "api": "cassandrarestores",
    },
    # catalog.cattle.io
    ("App", "catalog.cattle.io"): {
        "api_paths": ["apis/catalog.cattle.io/v1/"],
        "api": "apps",
    },
    ("ClusterRepo", "catalog.cattle.io"): {
        "api_paths": ["apis/catalog.cattle.io/v1/"],
        "api": "clusterrepos",
        "namespaced": False,
    },
    ("Operation", "catalog.cattle.io"): {
        "api_paths": ["apis/catalog.cattle.io/v1/"],
        "api": "operations",
    },
    ("UIPlugin", "catalog.cattle.io"): {
        "api_paths": ["apis/catalog.cattle.io/v1/"],
        "api": "uiplugins",
    },
    # catalogd.operatorframework.io
    ("BundleMetadata", "catalogd.operatorframework.io"): {
        "api_paths": ["apis/catalogd.operatorframework.io/v1alpha1/"],
        "api": "bundlemetadata",
        "namespaced": False,
    },
    ("CatalogMetadata", "catalogd.operatorframework.io"): {
        "api_paths": ["apis/catalogd.operatorframework.io/v1alpha1/"],
        "api": "catalogmetadata",
        "namespaced": False,
    },
    ("Catalog", "catalogd.operatorframework.io"): {
        "api_paths": ["apis/catalogd.operatorframework.io/v1alpha1/"],
        "api": "catalogs",
        "namespaced": False,
    },
    ("ClusterCatalog", "catalogd.operatorframework.io"): {
        "api_paths": ["apis/catalogd.operatorframework.io/v1alpha1/"],
        "api": "clustercatalogs",
        "namespaced": False,
    },
    ("Package", "catalogd.operatorframework.io"): {
        "api_paths": ["apis/catalogd.operatorframework.io/v1alpha1/"],
        "api": "packages",
        "namespaced": False,
    },
    # cdi.internal.virtualization.deckhouse.io
    ("InternalVirtualizationCDI", "cdi.internal.virtualization.deckhouse.io"): {
        "api_paths": ["apis/cdi.internal.virtualization.deckhouse.io/v1beta1/"],
        "api": "internalvirtualizationcdis",
        "namespaced": False,
    },
    # cdi.kubevirt.io
    ("CDI", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "cdis",
        "namespaced": False,
    },
    ("CDIConfig", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "cdiconfigs",
        "namespaced": False,
    },
    ("DataImportCron", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "dataimportcrons",
    },
    ("DataSource", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "datasources",
    },
    ("DataVolume", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "datavolumes",
    },
    ("ObjectTransfer", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "objecttransfers",
        "namespaced": False,
    },
    ("StorageProfile", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "storageprofiles",
        "namespaced": False,
    },
    ("VolumeCloneSource", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "volumeclonesources",
    },
    ("VolumeImportSource", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "volumeimportsources",
    },
    ("VolumeUploadSource", "cdi.kubevirt.io"): {
        "api_paths": ["apis/cdi.kubevirt.io/v1beta1/"],
        "api": "volumeuploadsources",
    },
    # ceph.rook.io
    ("CephBlockPoolRadosNamespace", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephblockpoolradosnamespaces",
    },
    ("CephBlockPool", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephblockpools",
    },
    ("CephBucketNotification", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephbucketnotifications",
    },
    ("CephBucketTopic", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephbuckettopics",
    },
    ("CephClient", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephclients",
    },
    ("CephCluster", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephclusters",
    },
    ("CephCOSIDriver", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephcosidrivers",
    },
    ("CephFilesystemMirror", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephfilesystemmirrors",
    },
    ("CephFilesystem", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephfilesystems",
    },
    ("CephFilesystemSubVolumeGroup", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephfilesystemsubvolumegroups",
    },
    ("CephNFS", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephnfses",
    },
    ("CephNVMeOFGateway", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephnvmeofgateways",
    },
    ("CephObjectRealm", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephobjectrealms",
    },
    ("CephObjectStore", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephobjectstores",
    },
    ("CephObjectStoreAccount", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephobjectstoreaccounts",
    },
    ("CephObjectStoreUser", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephobjectstoreusers",
    },
    ("CephObjectZoneGroup", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephobjectzonegroups",
    },
    ("CephObjectZone", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephobjectzones",
    },
    ("CephRBDMirror", "ceph.rook.io"): {
        "api_paths": ["apis/ceph.rook.io/v1/"],
        "api": "cephrbdmirrors",
    },
    # cert-manager.io
    ("Certificate", "cert-manager.io"): {
        "api_paths": ["apis/cert-manager.io/v1/",
                      "apis/cert-manager.io/v1alpha2/"],
        "api": "certificates",
    },
    ("CertificateRequest", "cert-manager.io"): {
        "api_paths": ["apis/cert-manager.io/v1/",
                      "apis/cert-manager.io/v1alpha2/"],
        "api": "certificaterequests",
    },
    ("ClusterIssuer", "cert-manager.io"): {
        "api_paths": ["apis/cert-manager.io/v1/",
                      "apis/cert-manager.io/v1alpha2/"],
        "api": "clusterissuers",
        "namespaced": False,
    },
    ("Issuer", "cert-manager.io"): {
        "api_paths": ["apis/cert-manager.io/v1/",
                      "apis/cert-manager.io/v1alpha2/"],
        "api": "issuers",
    },
    # certmonitor.nachoperator.io
    ("CertificateMonitor", "certmonitor.nachoperator.io"): {
        "api_paths": ["apis/certmonitor.nachoperator.io/v1alpha1/"],
        "api": "certificatemonitors",
    },
    # cilium.io
    ("CiliumBGPAdvertisement", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumbgpadvertisements",
        "namespaced": False,
    },
    ("CiliumBGPClusterConfig", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumbgpclusterconfigs",
        "namespaced": False,
    },
    ("CiliumBGPNodeConfigOverride", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumbgpnodeconfigoverrides",
        "namespaced": False,
    },
    ("CiliumBGPNodeConfig", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumbgpnodeconfigs",
        "namespaced": False,
    },
    ("CiliumBGPPeerConfig", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumbgppeerconfigs",
        "namespaced": False,
    },
    ("CiliumBGPPeeringPolicy", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumbgppeeringpolicies",
        "namespaced": False,
    },
    ("CiliumCIDRGroup", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/",
                      "apis/cilium.io/v2alpha1/"],
        "api": "ciliumcidrgroups",
        "namespaced": False,
    },
    ("CiliumClusterwideEnvoyConfig", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumclusterwideenvoyconfigs",
        "namespaced": False,
    },
    ("CiliumClusterwideNetworkPolicy", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumclusterwidenetworkpolicies",
        "namespaced": False,
    },
    ("CiliumEgressGatewayPolicy", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumegressgatewaypolicies",
        "namespaced": False,
    },
    ("CiliumEndpoint", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumendpoints",
    },
    ("CiliumEndpointSlice", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumendpointslices",
        "namespaced": False,
    },
    ("CiliumEnvoyConfig", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumenvoyconfigs",
    },
    ("CiliumExternalWorkload", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumexternalworkloads",
        "namespaced": False,
    },
    ("CiliumIdentity", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumidentities",
        "namespaced": False,
    },
    ("CiliumL2AnnouncementPolicy", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliuml2announcementpolicies",
        "namespaced": False,
    },
    ("CiliumLoadBalancerIPPool", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/",
                      "apis/cilium.io/v2alpha1/"],
        "api": "ciliumloadbalancerippools",
        "namespaced": False,
    },
    ("CiliumLocalRedirectPolicy", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumlocalredirectpolicies",
    },
    ("CiliumNetworkPolicy", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumnetworkpolicies",
    },
    ("CiliumNode", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/"],
        "api": "ciliumnodes",
        "namespaced": False,
    },
    ("CiliumNodeConfig", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2/", "apis/cilium.io/v2alpha1/"],
        "api": "ciliumnodeconfigs",
    },
    ("CiliumPodIPPool", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v2alpha1/"],
        "api": "ciliumpodippools",
        "namespaced": False,
    },
    ("TracingPolicy", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v1alpha1/"],
        "api": "tracingpolicies",
        "namespaced": False,
    },
    ("TracingPolicyNamespaced", "cilium.io"): {
        "api_paths": ["apis/cilium.io/v1alpha1/"],
        "api": "tracingpoliciesnamespaced",
    },
    # cis.cattle.io
    ("ClusterScanBenchmark", "cis.cattle.io"): {
        "api_paths": ["apis/cis.cattle.io/v1/"],
        "api": "clusterscanbenchmarks",
        "namespaced": False,
    },
    ("ClusterScanProfile", "cis.cattle.io"): {
        "api_paths": ["apis/cis.cattle.io/v1/"],
        "api": "clusterscanprofiles",
        "namespaced": False,
    },
    ("ClusterScanReport", "cis.cattle.io"): {
        "api_paths": ["apis/cis.cattle.io/v1/"],
        "api": "clusterscanreports",
        "namespaced": False,
    },
    ("ClusterScan", "cis.cattle.io"): {
        "api_paths": ["apis/cis.cattle.io/v1/"],
        "api": "clusterscans",
        "namespaced": False,
    },
    # clickhouse-keeper.altinity.com
    ("ClickHouseKeeperInstallation", "clickhouse-keeper.altinity.com"): {
        "api_paths": ["apis/clickhouse-keeper.altinity.com/v1/"],
        "api": "clickhousekeeperinstallations",
    },
    # clickhouse.altinity.com
    ("ClickHouseInstallation", "clickhouse.altinity.com"): {
        "api_paths": ["apis/clickhouse.altinity.com/v1/"],
        "api": "clickhouseinstallations",
    },
    ("ClickHouseInstallationTemplate", "clickhouse.altinity.com"): {
        "api_paths": ["apis/clickhouse.altinity.com/v1/"],
        "api": "clickhouseinstallationtemplates",
    },
    ("ClickHouseOperatorConfiguration", "clickhouse.altinity.com"): {
        "api_paths": ["apis/clickhouse.altinity.com/v1/"],
        "api": "clickhouseoperatorconfigurations",
    },
    # clone.kubevirt.io
    ("VirtualMachineClone", "clone.kubevirt.io"): {
        "api_paths": ["apis/clone.kubevirt.io/v1beta1/",
                      "apis/clone.kubevirt.io/v1alpha1/"],
        "api": "virtualmachineclones",
    },
    # cloudcredential.openshift.io
    ("CredentialsRequest", "cloudcredential.openshift.io"): {
        "api_paths": ["apis/cloudcredential.openshift.io/v1/"],
        "api": "credentialsrequests",
    },
    # cluster.loft.sh
    ("ClusterQuota", "cluster.loft.sh"): {
        "api_paths": ["apis/cluster.loft.sh/v1/"],
        "api": "clusterquotas",
        "namespaced": False,
    },
    ("HelmRelease", "cluster.loft.sh"): {
        "api_paths": ["apis/cluster.loft.sh/v1/"],
        "api": "helmreleases",
    },
    ("LocalClusterAccess", "cluster.loft.sh"): {
        "api_paths": ["apis/cluster.loft.sh/v1/"],
        "api": "localclusteraccesses",
        "namespaced": False,
    },
    ("SleepModeConfig", "cluster.loft.sh"): {
        "api_paths": ["apis/cluster.loft.sh/v1/"],
        "api": "sleepmodeconfigs",
    },
    ("Space", "cluster.loft.sh"): {
        "api_paths": ["apis/cluster.loft.sh/v1/"],
        "api": "spaces",
        "namespaced": False,
    },
    ("VirtualCluster", "cluster.loft.sh"): {
        "api_paths": ["apis/cluster.loft.sh/v1/"],
        "api": "virtualclusters",
    },
    # compliance.cattle.io
    ("ClusterScanBenchmark", "compliance.cattle.io"): {
        "api_paths": ["apis/compliance.cattle.io/v1/"],
        "api": "clusterscanbenchmarks",
        "namespaced": False,
    },
    ("ClusterScanProfile", "compliance.cattle.io"): {
        "api_paths": ["apis/compliance.cattle.io/v1/"],
        "api": "clusterscanprofiles",
        "namespaced": False,
    },
    ("ClusterScanReport", "compliance.cattle.io"): {
        "api_paths": ["apis/compliance.cattle.io/v1/"],
        "api": "clusterscanreports",
        "namespaced": False,
    },
    ("ClusterScan", "compliance.cattle.io"): {
        "api_paths": ["apis/compliance.cattle.io/v1/"],
        "api": "clusterscans",
        "namespaced": False,
    },
    # components.platform.opendatahub.io
    ("CodeFlare", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "codeflares",
        "namespaced": False,
    },
    ("Dashboard", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "dashboards",
        "namespaced": False,
    },
    ("DataSciencePipelines", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "datasciencepipelines",
        "namespaced": False,
    },
    ("FeastOperator", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "feastoperators",
        "namespaced": False,
    },
    ("Kserve", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "kserves",
        "namespaced": False,
    },
    ("Kueue", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "kueues",
        "namespaced": False,
    },
    ("LlamaStackOperator", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "llamastackoperators",
        "namespaced": False,
    },
    ("ModelController", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "modelcontrollers",
        "namespaced": False,
    },
    ("ModelMeshServing", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "modelmeshservings",
        "namespaced": False,
    },
    ("ModelRegistry", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "modelregistries",
        "namespaced": False,
    },
    ("Ray", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "rays",
        "namespaced": False,
    },
    ("TrainingOperator", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "trainingoperators",
        "namespaced": False,
    },
    ("TrustyAI", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "trustyais",
        "namespaced": False,
    },
    ("Workbenches", "components.platform.opendatahub.io"): {
        "api_paths": ["apis/components.platform.opendatahub.io/v1alpha1/"],
        "api": "workbenches",
        "namespaced": False,
    },
    # confidentialcontainers.org
    ("CcRuntime", "confidentialcontainers.org"): {
        "api_paths": ["apis/confidentialcontainers.org/v1beta1/"],
        "api": "ccruntimes",
        "namespaced": False,
    },
    ("PeerPod", "confidentialcontainers.org"): {
        "api_paths": ["apis/confidentialcontainers.org/v1alpha1/"],
        "api": "peerpods",
    },
    # config.gatekeeper.sh
    ("Config", "config.gatekeeper.sh"): {
        "api_paths": ["apis/config.gatekeeper.sh/v1alpha1/"],
        "api": "configs",
    },
    # config.kio.kasten.io
    ("Policy", "config.kio.kasten.io"): {
        "api_paths": ["apis/config.kio.kasten.io/v1alpha1/"],
        "api": "policies",
    },
    ("Profile", "config.kio.kasten.io"): {
        "api_paths": ["apis/config.kio.kasten.io/v1alpha1/"],
        "api": "profiles",
    },
    # config.kiosk.sh
    ("AccountQuota", "config.kiosk.sh"): {
        "api_paths": ["apis/config.kiosk.sh/v1alpha1/"],
        "api": "accountquotas",
        "namespaced": False,
        "deprecated": "config.kiosk.sh/v1alpha1",
    },
    ("Account", "config.kiosk.sh"): {
        "api_paths": ["apis/config.kiosk.sh/v1alpha1/"],
        "api": "accounts",
        "namespaced": False,
        "deprecated": "config.kiosk.sh/v1alpha1",
    },
    ("TemplateInstance", "config.kiosk.sh"): {
        "api_paths": ["apis/config.kiosk.sh/v1alpha1/"],
        "api": "templateinstances",
        "deprecated": "config.kiosk.sh/v1alpha1",
    },
    ("Template", "config.kiosk.sh"): {
        "api_paths": ["apis/config.kiosk.sh/v1alpha1/"],
        "api": "templates",
        "namespaced": False,
        "deprecated": "config.kiosk.sh/v1alpha1",
    },
    # config.koordinator.sh
    ("ClusterColocationProfile", "config.koordinator.sh"): {
        "api_paths": ["apis/config.koordinator.sh/v1alpha1/"],
        "api": "clustercolocationprofiles",
        "namespaced": False,
    },
    # config.openshift.io
    ("APIServer", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "apiservers",
        "namespaced": False,
    },
    ("Authentication", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "authentications",
        "namespaced": False,
    },
    ("Backup", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1alpha1/"],
        "api": "backups",
        "namespaced": False,
    },
    ("Build", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "builds",
        "namespaced": False,
    },
    ("ClusterMonitoring", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1alpha1/"],
        "api": "clustermonitorings",
        "namespaced": False,
    },
    ("ClusterImagePolicy", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/",
                      "apis/config.openshift.io/v1alpha1/"],
        "api": "clusterimagepolicies",
        "namespaced": False,
    },
    ("ClusterOperator", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "clusteroperators",
        "namespaced": False,
    },
    ("ClusterVersion", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "clusterversions",
        "namespaced": False,
    },
    ("Console", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "consoles",
        "namespaced": False,
    },
    ("CRIOCredentialProviderConfig", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "criocredentialproviderconfigs",
        "namespaced": False,
    },
    ("DNS", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "dnses",
        "namespaced": False,
    },
    ("FeatureGate", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "featuregates",
        "namespaced": False,
    },
    ("HelmChartRepository", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1beta1/"],
        "api": "helmchartrepositories",
        "namespaced": False,
    },
    ("Image", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "images",
        "namespaced": False,
    },
    ("ImageContentPolicy", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "imagecontentpolicies",
        "namespaced": False,
    },
    ("ImageDigestMirrorSet", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "imagedigestmirrorsets",
        "namespaced": False,
    },
    ("ImagePolicy", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/",
                      "apis/config.openshift.io/v1alpha1/"],
        "api": "imagepolicies",
    },
    ("ImageTagMirrorSet", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "imagetagmirrorsets",
        "namespaced": False,
    },
    ("Infrastructure", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "infrastructures",
        "namespaced": False,
    },
    ("Ingress", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "ingresses",
        "namespaced": False,
    },
    ("InsightsDataGather", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/",
                      "apis/config.openshift.io/v1alpha2/"],
        "api": "insightsdatagathers",
        "namespaced": False,
    },
    ("Network", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "networks",
        "namespaced": False,
    },
    ("Node", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "nodes",
        "namespaced": False,
    },
    ("OAuth", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "oauths",
        "namespaced": False,
    },
    ("OperatorHub", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "operatorhubs",
        "namespaced": False,
    },
    ("PKI", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1alpha1/"],
        "api": "pkis",
        "namespaced": False,
    },
    ("Project", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "projects",
        "namespaced": False,
    },
    ("Proxy", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "proxies",
        "namespaced": False,
    },
    ("Scheduler", "config.openshift.io"): {
        "api_paths": ["apis/config.openshift.io/v1/"],
        "api": "schedulers",
        "namespaced": False,
    },
    # config.nri
    ("BalloonsPolicy", "config.nri"): {
        "api_paths": ["apis/config.nri/v1alpha1/"],
        "api": "balloonspolicies",
    },
    ("TopologyAwarePolicy", "config.nri"): {
        "api_paths": ["apis/config.nri/v1alpha1/"],
        "api": "topologyawarepolicies",
    },
    # config.projectsveltos.io
    ("ClusterConfiguration", "config.projectsveltos.io"): {
        "api_paths": ["apis/config.projectsveltos.io/v1beta1/"],
        "api": "clusterconfigurations",
    },
    ("ClusterProfile", "config.projectsveltos.io"): {
        "api_paths": ["apis/config.projectsveltos.io/v1beta1/"],
        "api": "clusterprofiles",
        "namespaced": False,
    },
    ("ClusterReport", "config.projectsveltos.io"): {
        "api_paths": ["apis/config.projectsveltos.io/v1beta1/"],
        "api": "clusterreports",
    },
    ("ClusterSummary", "config.projectsveltos.io"): {
        "api_paths": ["apis/config.projectsveltos.io/v1beta1/"],
        "api": "clustersummaries",
    },
    ("Profile", "config.projectsveltos.io"): {
        "api_paths": ["apis/config.projectsveltos.io/v1beta1/"],
        "api": "profiles",
    },
    # configuration.konghq.com
    ("KongClusterPlugin", "configuration.konghq.com"): {
        "api_paths": ["apis/configuration.konghq.com/v1/"],
        "api": "kongclusterplugins",
        "namespaced": False,
    },
    ("KongConsumer", "configuration.konghq.com"): {
        "api_paths": ["apis/configuration.konghq.com/v1/"],
        "api": "kongconsumers",
    },
    ("KongIngress", "configuration.konghq.com"): {
        "api_paths": ["apis/configuration.konghq.com/v1/"],
        "api": "kongingresses",
    },
    ("KongPlugin", "configuration.konghq.com"): {
        "api_paths": ["apis/configuration.konghq.com/v1/"],
        "api": "kongplugins",
    },
    ("IngressClassParameters", "configuration.konghq.com"): {
        "api_paths": ["apis/configuration.konghq.com/v1alpha1/"],
        "api": "ingressclassparameterses",
    },
    ("TCPIngress", "configuration.konghq.com"): {
        "api_paths": ["apis/configuration.konghq.com/v1beta1/"],
        "api": "tcpingresses",
    },
    ("UDPIngress", "configuration.konghq.com"): {
        "api_paths": ["apis/configuration.konghq.com/v1beta1/"],
        "api": "udpingresses",
    },
    # config.volcano.sh
    ("ColocationConfiguration", "config.volcano.sh"): {
        "api_paths": ["apis/config.volcano.sh/v1alpha1/"],
        "api": "colocationconfigurations",
    },
    # connection.gatekeeper.sh
    ("Connection", "connection.gatekeeper.sh"): {
        "api_paths": ["apis/connection.gatekeeper.sh/v1alpha1/"],
        "api": "connections",
    },
    # console.openshift.io
    ("ConsoleCLIDownload", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/"],
        "api": "consoleclidownloads",
        "namespaced": False,
    },
    ("ConsoleExternalLogLink", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/"],
        "api": "consoleexternalloglinks",
        "namespaced": False,
    },
    ("ConsoleLink", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/"],
        "api": "consolelinks",
        "namespaced": False,
    },
    ("ConsoleNotification", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/"],
        "api": "consolenotifications",
        "namespaced": False,
    },
    ("ConsolePlugin", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/",
                      "apis/console.openshift.io/v1alpha1/"],
        "api": "consoleplugins",
        "namespaced": False,
    },
    ("ConsoleQuickStart", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/"],
        "api": "consolequickstarts",
        "namespaced": False,
    },
    ("ConsoleSample", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/"],
        "api": "consolesamples",
        "namespaced": False,
    },
    ("ConsoleYAMLSample", "console.openshift.io"): {
        "api_paths": ["apis/console.openshift.io/v1/"],
        "api": "consoleyamlsamples",
        "namespaced": False,
    },
    # containerservice.azure.com
    ("ManagedCluster", "containerservice.azure.com"): {
        "api_paths": ["apis/containerservice.azure.com/v1api20210501/"],
        "api": "managedclusters",
    },
    ("ManagedClustersAgentPool", "containerservice.azure.com"): {
        "api_paths": ["apis/containerservice.azure.com/v1api20210501/"],
        "api": "managedclustersagentpools",
    },
    ("FleetsMember", "containerservice.azure.com"): {
        "api_paths": ["apis/containerservice.azure.com/v1api20230315preview/"],
        "api": "fleetsmembers",
    },
    # controlplane.antrea.io
    ("AddressGroup", "controlplane.antrea.io"): {
        "api_paths": ["apis/controlplane.antrea.io/v1beta2/"],
        "api": "addressgroups",
        "namespaced": False,
    },
    ("AppliedToGroup", "controlplane.antrea.io"): {
        "api_paths": ["apis/controlplane.antrea.io/v1beta2/"],
        "api": "appliedtogroups",
        "namespaced": False,
    },
    ("EgressGroup", "controlplane.antrea.io"): {
        "api_paths": ["apis/controlplane.antrea.io/v1beta2/"],
        "api": "egressgroups",
        "namespaced": False,
    },
    ("NetworkPolicy", "controlplane.antrea.io"): {
        "api_paths": ["apis/controlplane.antrea.io/v1beta2/"],
        "api": "networkpolicies",
        "namespaced": False,
    },
    ("SupportBundleCollection", "controlplane.antrea.io"): {
        "api_paths": ["apis/controlplane.antrea.io/v1beta2/"],
        "api": "supportbundlecollections",
        "namespaced": False,
    },
    # controlplane.operator.openshift.io
    ("PodNetworkConnectivityCheck", "controlplane.operator.openshift.io"): {
        "api_paths": ["apis/controlplane.operator.openshift.io/v1alpha1/"],
        "api": "podnetworkconnectivitychecks",
    },
    # core.rukpak.io
    ("BundleDeployment", "core.rukpak.io"): {
        "api_paths": ["apis/core.rukpak.io/v1alpha2/",
                      "apis/core.rukpak.io/v1alpha1/"],
        "api": "bundledeployments",
        "namespaced": False,
    },
    ("Bundle", "core.rukpak.io"): {
        "api_paths": ["apis/core.rukpak.io/v1alpha1/"],
        "api": "bundles",
        "namespaced": False,
    },
    # criresmgr.intel.com
    ("Adjustment", "criresmgr.intel.com"): {
        "api_paths": ["apis/criresmgr.intel.com/v1alpha1/"],
        "api": "adjustments",
    },
    # cr.kanister.io
    ("ActionSet", "cr.kanister.io"): {
        "api_paths": ["apis/cr.kanister.io/v1alpha1/"],
        "api": "actionsets",
    },
    ("Blueprint", "cr.kanister.io"): {
        "api_paths": ["apis/cr.kanister.io/v1alpha1/"],
        "api": "blueprints",
    },
    ("Profile", "cr.kanister.io"): {
        "api_paths": ["apis/cr.kanister.io/v1alpha1/"],
        "api": "profiles",
    },
    # crd.antrea.io
    ("AntreaAgentInfo", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/"],
        "api": "antreaagentinfos",
        "namespaced": False,
    },
    ("AntreaControllerInfo", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/"],
        "api": "antreacontrollerinfos",
        "namespaced": False,
    },
    ("AntreaNodeConfig", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha1/"],
        "api": "antreanodeconfigs",
        "namespaced": False,
    },
    ("BGPPolicy", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha1/"],
        "api": "bgppolicies",
        "namespaced": False,
    },
    ("ClusterGroup", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha3/"],
        "api": "clustergroups",
        "namespaced": False,
    },
    ("ClusterNetworkPolicy", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha1/"],
        "api": "clusternetworkpolicies",
        "namespaced": False,
    },
    ("Egress", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha2/"],
        "api": "egresses",
        "namespaced": False,
    },
    ("ExternalEntity", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha2/"],
        "api": "externalentities",
    },
    ("ExternalIPPool", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha2/"],
        "api": "externalippools",
        "namespaced": False,
    },
    ("ExternalNode", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha1/"],
        "api": "externalnodes",
    },
    ("FlowExporterDestination", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha1/"],
        "api": "flowexporterdestinations",
        "namespaced": False,
    },
    ("Group", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha3/"],
        "api": "groups",
    },
    ("IPPool", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha2/"],
        "api": "ippools",
        "namespaced": False,
    },
    ("NetworkPolicy", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha1/"],
        "api": "networkpolicies",
    },
    ("NodeLatencyMonitor", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha1/"],
        "api": "nodelatencymonitors",
        "namespaced": False,
    },
    ("PacketCapture", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha1/"],
        "api": "packetcaptures",
        "namespaced": False,
    },
    ("SupportBundleCollection", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha1/"],
        "api": "supportbundlecollections",
        "namespaced": False,
    },
    ("Tier", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha1/"],
        "api": "tiers",
        "namespaced": False,
    },
    ("Traceflow", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1beta1/",
                      "apis/crd.antrea.io/v1alpha1/"],
        "api": "traceflows",
        "namespaced": False,
    },
    ("TrafficControl", "crd.antrea.io"): {
        "api_paths": ["apis/crd.antrea.io/v1alpha2/"],
        "api": "trafficcontrols",
        "namespaced": False,
    },
    # crd.projectcalico.org
    ("BGPConfiguration", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "bgpconfigurations",
        "namespaced": False,
    },
    ("BGPFilter", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "bgpfilters",
        "namespaced": False,
    },
    ("BGPPeer", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "bgppeers",
        "namespaced": False,
    },
    ("BlockAffinity", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "blockaffinities",
        "namespaced": False,
    },
    ("CalicoNodeStatus", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "caliconodestatuses",
        "namespaced": False,
    },
    ("ClusterInformation", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "clusterinformations",
        "namespaced": False,
    },
    ("FelixConfiguration", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "felixconfigurations",
        "namespaced": False,
    },
    ("GlobalNetworkPolicy", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "globalnetworkpolicies",
        "namespaced": False,
    },
    ("GlobalNetworkSet", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "globalnetworksets",
        "namespaced": False,
    },
    ("HostEndpoint", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "hostendpoints",
        "namespaced": False,
    },
    ("IPAMBlock", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "ipamblocks",
        "namespaced": False,
    },
    ("IPAMConfig", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "ipamconfigs",
        "namespaced": False,
    },
    ("IPAMHandle", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "ipamhandles",
        "namespaced": False,
    },
    ("IPPool", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "ippools",
        "namespaced": False,
    },
    ("IPReservation", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "ipreservations",
        "namespaced": False,
    },
    ("KubeControllersConfiguration", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "kubecontrollersconfigurations",
        "namespaced": False,
    },
    ("NetworkPolicy", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "networkpolicies",
    },
    ("NetworkSet", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "networksets",
    },
    ("StagedGlobalNetworkPolicy", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "stagedglobalnetworkpolicies",
        "namespaced": False,
    },
    ("StagedKubernetesNetworkPolicy", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "stagedkubernetesnetworkpolicies",
    },
    ("StagedNetworkPolicy", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "stagednetworkpolicies",
    },
    ("Tier", "crd.projectcalico.org"): {
        "api_paths": ["apis/crd.projectcalico.org/v1/"],
        "api": "tiers",
        "namespaced": False,
    },
    # csi.ceph.io
    ("CephConnection", "csi.ceph.io"): {
        "api_paths": ["apis/csi.ceph.io/v1/"],
        "api": "cephconnections",
    },
    ("ClientProfileMapping", "csi.ceph.io"): {
        "api_paths": ["apis/csi.ceph.io/v1/"],
        "api": "clientprofilemappings",
    },
    ("ClientProfile", "csi.ceph.io"): {
        "api_paths": ["apis/csi.ceph.io/v1/"],
        "api": "clientprofiles",
    },
    ("Driver", "csi.ceph.io"): {
        "api_paths": ["apis/csi.ceph.io/v1/"],
        "api": "drivers",
    },
    ("OperatorConfig", "csi.ceph.io"): {
        "api_paths": ["apis/csi.ceph.io/v1/"],
        "api": "operatorconfigs",
    },
    # dapr.io
    ("Component", "dapr.io"): {
        "api_paths": ["apis/dapr.io/v1alpha1/"],
        "api": "components",
    },
    ("Configuration", "dapr.io"): {
        "api_paths": ["apis/dapr.io/v1alpha1/"],
        "api": "configurations",
    },
    ("HTTPEndpoint", "dapr.io"): {
        "api_paths": ["apis/dapr.io/v1alpha1/"],
        "api": "httpendpoints",
    },
    ("MCPServer", "dapr.io"): {
        "api_paths": ["apis/dapr.io/v1alpha1/"],
        "api": "mcpservers",
    },
    ("Resiliency", "dapr.io"): {
        "api_paths": ["apis/dapr.io/v1alpha1/"],
        "api": "resiliencies",
    },
    ("Subscription", "dapr.io"): {
        "api_paths": ["apis/dapr.io/v2alpha1/"],
        "api": "subscriptions",
    },
    ("WorkflowAccessPolicy", "dapr.io"): {
        "api_paths": ["apis/dapr.io/v1alpha1/"],
        "api": "workflowaccesspolicies",
    },
    # datasciencecluster.opendatahub.io
    ("DataScienceCluster", "datasciencecluster.opendatahub.io"): {
        "api_paths": ["apis/datasciencecluster.opendatahub.io/v1/"],
        "api": "datascienceclusters",
    },
    # deckhouse.io
    ("ApplicationPackage", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "applicationpackages",
        "namespaced": False,
    },
    ("ApplicationPackageVersion", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "applicationpackageversions",
        "namespaced": False,
    },
    ("Application", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "applications",
    },
    ("AuthorizationRule", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "authorizationrules",
    },
    ("ClusterAlert", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "clusteralerts",
        "namespaced": False,
    },
    ("ClusterAuthorizationRule", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "clusterauthorizationrules",
        "namespaced": False,
    },
    ("ClusterDaemonSetMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "clusterdaemonsetmetrics",
        "namespaced": False,
    },
    ("ClusterDeploymentMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "clusterdeploymentmetrics",
        "namespaced": False,
    },
    ("ClusterIngressMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "clusteringressmetrics",
        "namespaced": False,
    },
    ("ClusterLogDestination", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/",
                      "apis/deckhouse.io/v1alpha1/"],
        "api": "clusterlogdestinations",
        "namespaced": False,
    },
    ("ClusterLoggingConfig", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/"],
        "api": "clusterloggingconfigs",
        "namespaced": False,
    },
    ("ClusterPodMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "clusterpodmetrics",
        "namespaced": False,
    },
    ("ClusterServiceMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "clusterservicemetrics",
        "namespaced": False,
    },
    ("ClusterStatefulSetMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "clusterstatefulsetmetrics",
        "namespaced": False,
    },
    ("ConversionWebhook", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "conversionwebhooks",
        "namespaced": False,
    },
    ("CustomAlertmanager", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "customalertmanagers",
        "namespaced": False,
    },
    ("CustomPrometheusRules", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "customprometheusrules",
        "namespaced": False,
    },
    ("DaemonSetMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "daemonsetmetrics",
    },
    ("DeckhouseRelease", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "deckhousereleases",
        "namespaced": False,
    },
    ("DeploymentMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "deploymentmetrics",
    },
    ("Descheduler", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/"],
        "api": "deschedulers",
        "namespaced": False,
    },
    ("DexAuthenticator", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "dexauthenticators",
    },
    ("DexClient", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "dexclients",
    },
    ("DexProvider", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "dexproviders",
        "namespaced": False,
    },
    ("Downtime", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "downtimes",
        "namespaced": False,
    },
    ("GrafanaAdditionalDatasource", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "grafanaadditionaldatasources",
        "namespaced": False,
    },
    ("GrafanaAlertsChannel", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "grafanaalertschannels",
        "namespaced": False,
    },
    ("GrafanaDashboardDefinition", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "grafanadashboarddefinitions",
        "namespaced": False,
    },
    ("Group", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "groups",
        "namespaced": False,
    },
    ("HubbleMonitoringConfig", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "hubblemonitoringconfigs",
        "namespaced": False,
    },
    ("IngressIstioController", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "ingressistiocontrollers",
        "namespaced": False,
    },
    ("IngressMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "ingressmetrics",
    },
    ("IngressNginxController", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "ingressnginxcontrollers",
        "namespaced": False,
    },
    ("Instance", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "instances",
        "namespaced": False,
    },
    ("InstanceTypesCatalog", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "instancetypescatalogs",
        "namespaced": False,
    },
    ("LocalPathProvisioner", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "localpathprovisioners",
        "namespaced": False,
    },
    ("Module", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "modules",
        "namespaced": False,
    },
    ("ModuleConfig", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "moduleconfigs",
        "namespaced": False,
    },
    ("ModuleDocumentation", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "moduledocumentations",
        "namespaced": False,
    },
    ("ModuleRelease", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "modulereleases",
        "namespaced": False,
    },
    ("ModulePullOverride", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/"],
        "api": "modulepulloverrides",
        "namespaced": False,
    },
    ("ModuleSettingsDefinition", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "modulesettingsdefinitions",
        "namespaced": False,
    },
    ("ModuleSource", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "modulesources",
        "namespaced": False,
    },
    ("ModuleUpdatePolicy", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/"],
        "api": "moduleupdatepolicies",
        "namespaced": False,
    },
    ("NamespaceMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "namespacemetrics",
    },
    ("NodeGroup", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "nodegroups",
        "namespaced": False,
    },
    ("NodeGroupConfiguration", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "nodegroupconfigurations",
        "namespaced": False,
    },
    ("NodeUser", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "nodeusers",
        "namespaced": False,
    },
    ("ObjectKeeper", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "objectkeepers",
        "namespaced": False,
    },
    ("OperationPolicy", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "operationpolicies",
        "namespaced": False,
    },
    ("PackageRepository", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "packagerepositories",
        "namespaced": False,
    },
    ("PackageRepositoryOperation", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "packagerepositoryoperations",
        "namespaced": False,
    },
    ("PodMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "podmetrics",
    },
    ("PodLoggingConfig", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "podloggingconfigs",
    },
    ("Project", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/"],
        "api": "projects",
        "namespaced": False,
    },
    ("ProjectTemplate", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "projecttemplates",
        "namespaced": False,
    },
    ("PrometheusRemoteWrite", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "prometheusremotewrites",
        "namespaced": False,
    },
    ("SecretsStoreImport", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "secretsstoreimports",
    },
    ("SecurityPolicy", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "securitypolicies",
        "namespaced": False,
    },
    ("SecurityPolicyException", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "securitypolicyexceptions",
    },
    ("ServiceMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "servicemetrics",
    },
    ("SSHCredentials", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/"],
        "api": "sshcredentials",
        "namespaced": False,
    },
    ("StatefulSetMetric", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1beta1/"],
        "api": "statefulsetmetrics",
    },
    ("StaticInstance", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha2/"],
        "api": "staticinstances",
        "namespaced": False,
    },
    ("UpmeterHookProbe", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "upmeterhookprobes",
        "namespaced": False,
    },
    ("UpmeterRemoteWrite", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "upmeterremotewrites",
        "namespaced": False,
    },
    ("User", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "users",
        "namespaced": False,
    },
    ("UserOperation", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1/"],
        "api": "useroperations",
        "namespaced": False,
    },
    ("ValidationWebhook", "deckhouse.io"): {
        "api_paths": ["apis/deckhouse.io/v1alpha1/"],
        "api": "validationwebhooks",
        "namespaced": False,
    },
    # deviceplugin.intel.com
    ("DlbDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "dlbdeviceplugins",
        "namespaced": False,
    },
    ("DsaDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "dsadeviceplugins",
        "namespaced": False,
    },
    ("FpgaDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "fpgadeviceplugins",
        "namespaced": False,
    },
    ("GpuDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "gpudeviceplugins",
        "namespaced": False,
    },
    ("IaaDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "iaadeviceplugins",
        "namespaced": False,
    },
    ("NpuDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "npudeviceplugins",
        "namespaced": False,
    },
    ("QatDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "qatdeviceplugins",
        "namespaced": False,
    },
    ("SgxDevicePlugin", "deviceplugin.intel.com"): {
        "api_paths": ["apis/deviceplugin.intel.com/v1/"],
        "api": "sgxdeviceplugins",
        "namespaced": False,
    },
    # devices.harvesterhci.io
    ("MigConfiguration", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "migconfigurations",
        "namespaced": False,
    },
    ("Node", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "nodes",
        "namespaced": False,
    },
    ("PCIDeviceClaim", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "pcideviceclaims",
        "namespaced": False,
    },
    ("PCIDevice", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "pcidevices",
        "namespaced": False,
    },
    ("SRIOVGPUDevice", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "sriovgpudevices",
        "namespaced": False,
    },
    ("SRIOVNetworkDevice", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "sriovnetworkdevices",
        "namespaced": False,
    },
    ("USBDeviceClaim", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "usbdeviceclaims",
        "namespaced": False,
    },
    ("USBDevice", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "usbdevices",
        "namespaced": False,
    },
    ("VGPUDevice", "devices.harvesterhci.io"): {
        "api_paths": ["apis/devices.harvesterhci.io/v1beta1/"],
        "api": "vgpudevices",
        "namespaced": False,
    },
    # devices.kubeedge.io
    ("DeviceModel", "devices.kubeedge.io"): {
        "api_paths": ["apis/devices.kubeedge.io/v1beta1/"],
        "api": "devicemodels",
    },
    ("Device", "devices.kubeedge.io"): {
        "api_paths": ["apis/devices.kubeedge.io/v1beta1/"],
        "api": "devices",
    },
    # dex.coreos.com
    ("AuthCode", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "authcodes",
    },
    ("AuthRequest", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "authrequests",
    },
    ("AuthSession", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "authsessions",
    },
    ("Connector", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "connectors",
    },
    ("DeviceRequest", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "devicerequests",
    },
    ("DeviceToken", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "devicetokens",
    },
    ("OAuth2Client", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "oauth2clients",
    },
    ("OfflineSessions", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "offlinesessionses",
    },
    ("Password", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "passwords",
    },
    ("RefreshToken", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "refreshtokens",
    },
    ("SigningKey", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "signingkeies",
    },
    ("UserIdentity", "dex.coreos.com"): {
        "api_paths": ["apis/dex.coreos.com/v1/"],
        "api": "useridentities",
    },
    # dist.kio.kasten.io
    ("Bootstrap", "dist.kio.kasten.io"): {
        "api_paths": ["apis/dist.kio.kasten.io/v1alpha1/"],
        "api": "bootstraps",
    },
    ("Cluster", "dist.kio.kasten.io"): {
        "api_paths": ["apis/dist.kio.kasten.io/v1alpha1/"],
        "api": "clusters",
    },
    ("Distribution", "dist.kio.kasten.io"): {
        "api_paths": ["apis/dist.kio.kasten.io/v1alpha1/"],
        "api": "distributions",
    },
    # dscinitialization.opendatahub.io
    ("DSCInitialization", "dscinitialization.opendatahub.io"): {
        "api_paths": ["apis/dscinitialization.opendatahub.io/v1/"],
        "api": "dscinitializations",
        "namespaced": False,
    },
    # dynatrace.com
    ("EdgeConnect", "dynatrace.com"): {
        "api_paths": ["apis/dynatrace.com/v1alpha2/"],
        "api": "edgeconnects",
    },
    ("DynaKube", "dynatrace.com"): {
        "api_paths": ["apis/dynatrace.com/v1beta6/"],
        "api": "dynakubes",
    },
    # ebpf.monitoring.dev
    ("EbpfDaemonSet", "ebpf.monitoring.dev"): {
        "api_paths": ["apis/ebpf.monitoring.dev/v1alpha1/"],
        "api": "ebpfdaemonsets",
    },
    # elasticsearch.k8s.elastic.co
    ("Elasticsearch", "elasticsearch.k8s.elastic.co"): {
        "api_paths": ["apis/elasticsearch.k8s.elastic.co/v1/"],
        "api": "elasticsearches",
    },
    # enterprisesearch.k8s.elastic.co
    ("EnterpriseSearch", "enterprisesearch.k8s.elastic.co"): {
        "api_paths": ["apis/enterprisesearch.k8s.elastic.co/v1/"],
        "api": "enterprisesearches",
    },
    # etcd.database.coreos.com
    ("EtcdCluster", "etcd.database.coreos.com"): {
        "api_paths": ["apis/etcd.database.coreos.com/v1beta2/"],
        "api": "etcdclusters",
    },
    # etcd.k0sproject.io
    ("EtcdMember", "etcd.k0sproject.io"): {
        "api_paths": ["apis/etcd.k0sproject.io/v1beta1/"],
        "api": "etcdmembers",
        "namespaced": False,
    },
    # expansion.gatekeeper.sh
    ("ExpansionTemplate", "expansion.gatekeeper.sh"): {
        "api_paths": ["apis/expansion.gatekeeper.sh/v1beta1/"],
        "api": "expansiontemplate",
        "namespaced": False,
    },
    # export.kubevirt.io
    ("VirtualMachineExport", "export.kubevirt.io"): {
        "api_paths": ["apis/export.kubevirt.io/v1/",
                      "apis/export.kubevirt.io/v1beta1/"],
        "api": "virtualmachineexports",
    },
    # ext.cattle.io
    ("Kubeconfig", "ext.cattle.io"): {
        "api_paths": ["apis/ext.cattle.io/v1/"],
        "api": "kubeconfigs",
        "namespaced": False,
    },
    ("Token", "ext.cattle.io"): {
        "api_paths": ["apis/ext.cattle.io/v1/"],
        "api": "tokens",
        "namespaced": False,
    },
    # extensions.istio.io
    ("TrafficExtension", "extensions.istio.io"): {
        "api_paths": ["apis/extensions.istio.io/v1alpha1/"],
        "api": "trafficextensions",
    },
    ("WasmPlugin", "extensions.istio.io"): {
        "api_paths": ["apis/extensions.istio.io/v1alpha1/",
                      "apis/install.istio.io/v1alpha1/"],
        "api": "wasmplugins",
    },
    # external-secrets.io
    ("PushSecret", "external-secrets.io"): {
        "api_paths": ["apis/external-secrets.io/v1alpha1/"],
        "api": "pushsecrets",
    },
    ("ClusterExternalSecret", "external-secrets.io"): {
        "api_paths": ["apis/external-secrets.io/v1beta1/"],
        "api": "clusterexternalsecrets",
        "namespaced": False,
    },
    ("ClusterSecretStore", "external-secrets.io"): {
        "api_paths": ["apis/external-secrets.io/v1beta1/"],
        "api": "clustersecretstores",
        "namespaced": False,
    },
    ("ExternalSecret", "external-secrets.io"): {
        "api_paths": ["apis/external-secrets.io/v1beta1/"],
        "api": "externalsecrets",
    },
    ("SecretStore", "external-secrets.io"): {
        "api_paths": ["apis/external-secrets.io/v1beta1/"],
        "api": "secretstores",
    },
    # externaldata.gatekeeper.sh
    ("Provider", "externaldata.gatekeeper.sh"): {
        "api_paths": ["apis/externaldata.gatekeeper.sh/v1beta1/"],
        "api": "providers",
        "namespaced": False,
    },
    # eventing.keda.sh
    ("CloudEventSource", "eventing.keda.sh"): {
        "api_paths": ["apis/eventing.keda.sh/v1alpha1/"],
        "api": "cloudeventsources",
    },
    ("ClusterCloudEventSource", "eventing.keda.sh"): {
        "api_paths": ["apis/eventing.keda.sh/v1alpha1/"],
        "api": "clustercloudeventsources",
        "namespaced": False,
    },
    # eventing.knative.dev
    ("Broker", "eventing.knative.dev"): {
        "api_paths": ["apis/eventing.knative.dev/v1/",
                      "apis/eventing.knative.dev/v1beta2/"],
        "api": "brokers",
    },
    ("EventPolicy", "eventing.knative.dev"): {
        "api_paths": ["apis/eventing.knative.dev/v1alpha1/"],
        "api": "eventpolicies",
    },
    ("EventTransform", "eventing.knative.dev"): {
        "api_paths": ["apis/eventing.knative.dev/v1alpha1/"],
        "api": "eventtransforms",
    },
    ("EventType", "eventing.knative.dev"): {
        "api_paths": ["apis/eventing.knative.dev/v1/",
                      "apis/eventing.knative.dev/v1beta3/"],
        "api": "eventtypes",
    },
    ("RequestReply", "eventing.knative.dev"): {
        "api_paths": ["apis/eventing.knative.dev/v1alpha1/"],
        "api": "requestreplies",
    },
    ("Trigger", "eventing.knative.dev"): {
        "api_paths": ["apis/eventing.knative.dev/v1/",
                      "apis/eventing.knative.dev/v1beta2/"],
        "api": "triggers",
    },
    # features.opendatahub.io
    ("FeatureTracker", "features.opendatahub.io"): {
        "api_paths": ["apis/features.opendatahub.io/v1/"],
        "api": "featuretrackers",
        "namespaced": False,
    },
    # flavor.kubevirt.io
    ("VirtualMachineClusterFlavor", "flavor.kubevirt.io"): {
        "api_paths": ["apis/flavor.kubevirt.io/v1alpha1/"],
        "api": "virtualmachineclusterflavors",
        "namespaced": False,
    },
    ("VirtualMachineFlavor", "flavor.kubevirt.io"): {
        "api_paths": ["apis/flavor.kubevirt.io/v1alpha1/"],
        "api": "virtualmachineflavors",
    },
    # fleet.cattle.io
    ("BundleDeployment", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "bundledeployments",
    },
    ("BundleNamespaceMapping", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "bundlenamespacemappings",
    },
    ("Bundle", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "bundles",
    },
    ("ClusterGroup", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "clustergroups",
    },
    ("ClusterRegistration", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "clusterregistrations",
    },
    ("ClusterRegistrationToken", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "clusterregistrationtokens",
    },
    ("Cluster", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "clusters",
    },
    ("Content", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "contents",
        "namespaced": False,
    },
    ("GitRepoRestriction", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "gitreporestrictions",
    },
    ("GitRepo", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "gitrepos",
    },
    ("HelmApp", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "helmapps",
    },
    ("HelmOp", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "helmops",
    },
    ("ImageScan", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "imagescans",
    },
    ("Policy", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "policies",
    },
    ("Schedule", "fleet.cattle.io"): {
        "api_paths": ["apis/fleet.cattle.io/v1alpha1/"],
        "api": "schedules",
    },
    # flows.knative.dev
    ("Parallel", "flows.knative.dev"): {
        "api_paths": ["apis/flows.knative.dev/v1/"],
        "api": "parallels",
    },
    ("Sequence", "flows.knative.dev"): {
        "api_paths": ["apis/flows.knative.dev/v1/"],
        "api": "sequences",
    },
    # flow.volcano.sh
    ("JobFlow", "flow.volcano.sh"): {
        "api_paths": ["apis/flow.volcano.sh/v1alpha1/"],
        "api": "jobflows",
    },
    ("JobTemplate", "flow.volcano.sh"): {
        "api_paths": ["apis/flow.volcano.sh/v1alpha1/"],
        "api": "jobtemplates",
    },
    # flux-framework.org
    ("MiniCluster", "flux-framework.org"): {
        "api_paths": ["apis/flux-framework.org/v1alpha2/"],
        "api": "miniclusters",
    },
    # forecastle.stakater.com
    ("ForecastleApp", "forecastle.stakater.com"): {
        "api_paths": ["apis/forecastle.stakater.com/v1alpha1/"],
        "api": "forecastleapps",
    },
    # forklift.cdi.kubevirt.io
    ("OpenstackVolumePopulator", "forklift.cdi.kubevirt.io"): {
        "api_paths": ["apis/forklift.cdi.kubevirt.io/v1beta1/"],
        "api": "openstackvolumepopulators",
    },
    ("OvirtVolumePopulator", "forklift.cdi.kubevirt.io"): {
        "api_paths": ["apis/forklift.cdi.kubevirt.io/v1beta1/"],
        "api": "ovirtvolumepopulators",
    },
    # fpga.intel.com
    ("AcceleratorFunction", "fpga.intel.com"): {
        "api_paths": ["apis/fpga.intel.com/v2/"],
        "api": "acceleratorfunctions",
    },
    ("FpgaRegion", "fpga.intel.com"): {
        "api_paths": ["apis/fpga.intel.com/v2/"],
        "api": "fpgaregions",
    },
    # frrk8s.metallb.io
    ("BGPSessionState", "frrk8s.metallb.io"): {
        "api_paths": ["apis/frrk8s.metallb.io/v1beta1/"],
        "api": "bgpsessionstates",
    },
    ("FRRConfiguration", "frrk8s.metallb.io"): {
        "api_paths": ["apis/frrk8s.metallb.io/v1beta1/"],
        "api": "frrconfigurations",
    },
    ("FRRK8sConfiguration", "frrk8s.metallb.io"): {
        "api_paths": ["apis/frrk8s.metallb.io/v1beta1/"],
        "api": "frrk8sconfigurations",
    },
    ("FRRNodeState", "frrk8s.metallb.io"): {
        "api_paths": ["apis/frrk8s.metallb.io/v1beta1/"],
        "api": "frrnodestates",
        "namespaced": False,
    },
    # game.kruise.io
    ("GameServer", "game.kruise.io"): {
        "api_paths": ["apis/game.kruise.io/v1alpha1/"],
        "api": "gameservers",
    },
    ("GameServerSet", "game.kruise.io"): {
        "api_paths": ["apis/game.kruise.io/v1alpha1/"],
        "api": "gameserversets",
    },
    # gateway.kgateway.dev
    ("Backend", "gateway.kgateway.dev"): {
        "api_paths": ["apis/gateway.kgateway.dev/v1alpha1/"],
        "api": "backends",
    },
    ("BackendConfigPolicy", "gateway.kgateway.dev"): {
        "api_paths": ["apis/gateway.kgateway.dev/v1alpha1/"],
        "api": "backendconfigpolicies",
    },
    ("DirectResponse", "gateway.kgateway.dev"): {
        "api_paths": ["apis/gateway.kgateway.dev/v1alpha1/"],
        "api": "directresponses",
    },
    ("GatewayExtension", "gateway.kgateway.dev"): {
        "api_paths": ["apis/gateway.kgateway.dev/v1alpha1/"],
        "api": "gatewayextensions",
    },
    ("GatewayParameters", "gateway.kgateway.dev"): {
        "api_paths": ["apis/gateway.kgateway.dev/v1alpha1/"],
        "api": "gatewayparameters",
    },
    ("HTTPListenerPolicy", "gateway.kgateway.dev"): {
        "api_paths": ["apis/gateway.kgateway.dev/v1alpha1/"],
        "api": "httplistenerpolicies",
    },
    ("TrafficPolicy", "gateway.kgateway.dev"): {
        "api_paths": ["apis/gateway.kgateway.dev/v1alpha1/"],
        "api": "trafficpolicies",
    },
    # gateway.nginx.org
    ("AuthenticationFilter", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "authenticationfilters",
    },
    ("ClientSettingsPolicy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "clientsettingspolicies",
    },
    ("NginxGateway", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "nginxgateways",
    },
    ("ProxySettingsPolicy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "proxysettingspolicies",
    },
    ("RateLimitPolicy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "ratelimitpolicies",
    },
    ("SnippetsFilter", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "snippetsfilters",
    },
    ("SnippetsPolicy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "snippetspolicies",
    },
    ("UpstreamSettingsPolicy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "upstreamsettingspolicies",
    },
    ("WAFPolicy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha1/"],
        "api": "wafpolicies",
    },
    ("NginxProxy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha2/"],
        "api": "nginxproxies",
    },
    ("ObservabilityPolicy", "gateway.nginx.org"): {
        "api_paths": ["apis/gateway.nginx.org/v1alpha2/"],
        "api": "observabilitypolicies",
    },
    # gaudi.resource.intel.com
    ("GaudiAllocationState", "gaudi.resource.intel.com"): {
        "api_paths": ["apis/gaudi.resource.intel.com/v1alpha1/"],
        "api": "gaudiallocationstates",
    },
    ("GaudiClaimParameters", "gaudi.resource.intel.com"): {
        "api_paths": ["apis/gaudi.resource.intel.com/v1alpha1/"],
        "api": "gaudiclaimparameters",
    },
    ("GaudiClassParameters", "gaudi.resource.intel.com"): {
        "api_paths": ["apis/gaudi.resource.intel.com/v1alpha1/"],
        "api": "gaudiclassparameters",
        "namespaced": False,
    },
    # generators.external-secrets.io
    ("ACRAccessToken", "generators.external-secrets.io"): {
        "api_paths": ["apis/generators.external-secrets.io/v1alpha1/"],
        "api": "acraccesstokens",
    },
    ("ECRAuthorizationToken", "generators.external-secrets.io"): {
        "api_paths": ["apis/generators.external-secrets.io/v1alpha1/"],
        "api": "ecrauthorizationtokens",
    },
    ("Fake", "generators.external-secrets.io"): {
        "api_paths": ["apis/generators.external-secrets.io/v1alpha1/"],
        "api": "fakes",
    },
    ("GCRAccessToken", "generators.external-secrets.io"): {
        "api_paths": ["apis/generators.external-secrets.io/v1alpha1/"],
        "api": "gcraccesstokens",
    },
    ("Password", "generators.external-secrets.io"): {
        "api_paths": ["apis/generators.external-secrets.io/v1alpha1/"],
        "api": "passwords",
    },
    # getambassador.io
    ("AuthService", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "authservices",
    },
    ("ConsulResolver", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "consulresolvers",
    },
    ("DevPortal", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "devportals",
    },
    ("Host", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "hosts",
    },
    ("KubernetesEndpointResolver", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "kubernetesendpointresolvers",
    },
    ("KubernetesServiceResolver", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "kubernetesserviceresolvers",
    },
    ("LogService", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "logservices",
    },
    ("Mapping", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "mappings",
    },
    ("Module", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "modules",
    },
    ("RateLimitService", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "ratelimitservices",
    },
    ("TCPMapping", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "tcpmappings",
    },
    ("TLSContext", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "tlscontexts",
    },
    ("TracingService", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v2/"],
        "api": "tracingservices",
    },
    ("Listener", "getambassador.io"): {
        "api_paths": ["apis/getambassador.io/v3alpha1/"],
        "api": "listeners",
    },
    # gmc.opea.io
    ("GMConnector", "gmc.opea.io"): {
        "api_paths": ["apis/gmc.opea.io/v1alpha3/"],
        "api": "gmconnectors",
    },
    # grafana.integreatly.org
    ("GrafanaAlertRuleGroup", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanaalertrulegroups",
    },
    ("GrafanaContactPoint", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanacontactpoints",
    },
    ("GrafanaDashboard", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanadashboards",
    },
    ("GrafanaDatasource", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanadatasources",
    },
    ("GrafanaFolder", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanafolders",
    },
    ("GrafanaLibraryPanel", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanalibrarypanels",
    },
    ("GrafanaMuteTiming", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanamutetimings",
    },
    ("GrafanaNotificationPolicy", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafananotificationpolicies",
    },
    ("GrafanaNotificationPolicyRoute", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafananotificationpolicyroutes",
    },
    ("GrafanaNotificationTemplate", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafananotificationtemplates",
    },
    ("GrafanaServiceAccount", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanaserviceaccounts",
    },
    ("Grafana", "grafana.integreatly.org"): {
        "api_paths": ["apis/grafana.integreatly.org/v1beta1/"],
        "api": "grafanas",
    },
    # grove.io
    ("ClusterTopology", "grove.io"): {
        "api_paths": ["apis/grove.io/v1alpha1/"],
        "api": "clustertopologies",
        "namespaced": False,
    },
    ("PodClique", "grove.io"): {
        "api_paths": ["apis/grove.io/v1alpha1/"],
        "api": "podcliques",
    },
    ("PodCliqueScalingGroup", "grove.io"): {
        "api_paths": ["apis/grove.io/v1alpha1/"],
        "api": "podcliquescalinggroups",
    },
    ("PodCliqueSet", "grove.io"): {
        "api_paths": ["apis/grove.io/v1alpha1/"],
        "api": "podcliquesets",
    },
    # habana.ai
    ("Workload", "habana.ai"): {
        "api_paths": ["apis/habana.ai/v1/"],
        "api": "workloads",
    },
    # habanalabs.habana.ai
    ("ClusterPolicy", "habanalabs.habana.ai"): {
        "api_paths": ["apis/habanalabs.habana.ai/v1/"],
        "api": "clusterpolicies",
        "namespaced": False,
    },
    # harvesterhci.io
    ("Addon", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "addons",
    },
    ("BlockDevice", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "blockdevices",
    },
    ("KeyPair", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "keypairs",
    },
    ("LVMVolumeGroup", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "lvmvolumegroups",
    },
    ("NetworkFilesystem", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "networkfilesystems",
    },
    ("Preference", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "preferences",
    },
    ("ResourceQuota", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "resourcequotas",
    },
    ("ScheduleVMBackup", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "schedulevmbackups",
    },
    ("Setting", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "settings",
        "namespaced": False,
    },
    ("SupportBundle", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "supportbundles",
    },
    ("UpgradeLog", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "upgradelogs",
    },
    ("Upgrade", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "upgrades",
    },
    ("Version", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "versions",
    },
    ("VirtualMachineBackup", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "virtualmachinebackups",
    },
    ("VirtualMachineImageDownloader", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "virtualmachineimagedownloaders",
    },
    ("VirtualMachineImage", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "virtualmachineimages",
    },
    ("VirtualMachineRestore", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "virtualmachinerestores",
    },
    ("VirtualMachineTemplate", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "virtualmachinetemplates",
    },
    ("VirtualMachineTemplateVersion", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "virtualmachinetemplateversions",
    },
    ("VolumeRemoteBackup", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "volumeremotebackups",
    },
    ("VolumeRemoteRestore", "harvesterhci.io"): {
        "api_paths": ["apis/harvesterhci.io/v1beta1/"],
        "api": "volumeremoterestores",
    },
    # hco.kubevirt.io
    ("HyperConverged", "hco.kubevirt.io"): {
        "api_paths": ["apis/hco.kubevirt.io/v1/",
                      "apis/hco.kubevirt.io/v1beta1/"],
        "api": "hyperconvergeds",
    },
    # helm.cattle.io
    ("HelmChartConfig", "helm.cattle.io"): {
        "api_paths": ["apis/helm.cattle.io/v1/"],
        "api": "helmchartconfigs",
    },
    ("HelmChart", "helm.cattle.io"): {
        "api_paths": ["apis/helm.cattle.io/v1/"],
        "api": "helmcharts",
    },
    # helm.deckhouse.io
    ("HelmClusterAddonChart", "helm.deckhouse.io"): {
        "api_paths": ["apis/helm.deckhouse.io/v1alpha1/"],
        "api": "helmclusteraddoncharts",
        "namespaced": False,
    },
    ("HelmClusterAddonRepository", "helm.deckhouse.io"): {
        "api_paths": ["apis/helm.deckhouse.io/v1alpha1/"],
        "api": "helmclusteraddonrepositories",
        "namespaced": False,
    },
    ("HelmClusterAddon", "helm.deckhouse.io"): {
        "api_paths": ["apis/helm.deckhouse.io/v1alpha1/"],
        "api": "helmclusteraddons",
        "namespaced": False,
    },
    # helm.internal.operator-helm.deckhouse.io
    ("InternalNelmOperatorHelmRelease", "helm.internal.operator-helm.deckhouse.io"): {
        "api_paths": ["apis/helm.internal.operator-helm.deckhouse.io/v2/"],
        "api": "internalnelmoperatorhelmreleases",
    },
    # helm.k0sproject.io
    ("Chart", "helm.k0sproject.io"): {
        "api_paths": ["apis/helm.k0sproject.io/v1beta1/"],
        "api": "charts",
    },
    # helm.openshift.io
    ("HelmChartRepository", "helm.openshift.io"): {
        "api_paths": ["apis/helm.openshift.io/v1beta1/"],
        "api": "helmchartrepositories",
        "namespaced": False,
    },
    ("ProjectHelmChartRepository", "helm.openshift.io"): {
        "api_paths": ["apis/helm.openshift.io/v1beta1/"],
        "api": "projecthelmchartrepositories",
    },
    # helm.toolkit.fluxcd.io
    ("HelmRelease", "helm.toolkit.fluxcd.io"): {
        "api_paths": ["apis/helm.toolkit.fluxcd.io/v2/",
                      "apis/helm.toolkit.fluxcd.io/v2beta2/",
                      "apis/helm.toolkit.fluxcd.io/v2beta1/"],
        "api": "helmreleases",
    },
    # hostpathprovisioner.kubevirt.io
    ("HostPathProvisioner", "hostpathprovisioner.kubevirt.io"): {
        "api_paths": ["apis/hostpathprovisioner.kubevirt.io/v1beta1/"],
        "api": "hostpathprovisioners",
        "namespaced": False,
    },
    # http.keda.sh
    ("HTTPScaledObject", "http.keda.sh"): {
        "api_paths": ["apis/http.keda.sh/v1alpha1/"],
        "api": "httpscaledobjects",
    },
    ("InterceptorRoute", "http.keda.sh"): {
        "api_paths": ["apis/http.keda.sh/v1beta1/"],
        "api": "interceptorroutes",
    },
    # hub.traefik.io
    ("AccessControlPolicy", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "accesscontrolpolicies",
        "namespaced": False,
    },
    ("AIService", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "aiservices",
    },
    ("APIAccess", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apiaccesses",
    },
    ("APIAuth", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apiauths",
    },
    ("APIBundle", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apibundles",
    },
    ("APICatalogItem", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apicatalogitems",
    },
    ("APIPlan", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apiplans",
    },
    ("APIPortal", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apiportals",
    },
    ("APIPortalAuth", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apiportalauths",
    },
    ("APIRateLimit", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apiratelimits",
    },
    ("API", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apis",
    },
    ("APIVersion", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "apiversions",
    },
    ("ContentItem", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "contentitems",
    },
    ("ManagedApplication", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "managedapplications",
    },
    ("ManagedSubscription", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "managedsubscriptions",
    },
    ("Uplink", "hub.traefik.io"): {
        "api_paths": ["apis/hub.traefik.io/v1alpha1/"],
        "api": "uplinks",
    },
    # image.openshift.io
    ("Image", "image.openshift.io"): {
        "api_paths": ["apis/image.openshift.io/v1/"],
        "api": "images",
        "namespaced": False,
    },
    ("ImageStream", "image.openshift.io"): {
        "api_paths": ["apis/image.openshift.io/v1/"],
        "api": "imagestreams",
    },
    ("ImageStreamTag", "image.openshift.io"): {
        "api_paths": ["apis/image.openshift.io/v1/"],
        "api": "imagestreamtags",
    },
    ("ImageTag", "image.openshift.io"): {
        "api_paths": ["apis/image.openshift.io/v1/"],
        "api": "imagetags",
    },
    # image.toolkit.fluxcd.io
    ("ImageUpdateAutomation", "image.toolkit.fluxcd.io"): {
        "api_paths": ["apis/image.toolkit.fluxcd.io/v1beta1/"],
        "api": "imageupdateautomations",
    },
    ("ImagePolicy", "image.toolkit.fluxcd.io"): {
        "api_paths": ["apis/image.toolkit.fluxcd.io/v1beta2/"],
        "api": "imagepolicies",
    },
    ("ImageRepository", "image.toolkit.fluxcd.io"): {
        "api_paths": ["apis/image.toolkit.fluxcd.io/v1beta2/"],
        "api": "imagerepositories",
    },
    # imageregistry.operator.openshift.io
    ("Config", "imageregistry.operator.openshift.io"): {
        "api_paths": ["apis/imageregistry.operator.openshift.io/v1/"],
        "api": "configs",
        "namespaced": False,
    },
    ("ImagePruner", "imageregistry.operator.openshift.io"): {
        "api_paths": ["apis/imageregistry.operator.openshift.io/v1/"],
        "api": "imagepruners",
        "namespaced": False,
    },
    # infrastructure.opendatahub.io
    ("HardwareProfile", "infrastructure.opendatahub.io"): {
        "api_paths": ["apis/infrastructure.opendatahub.io/v1alpha1/"],
        "api": "hardwareprofiles",
    },
    # ingress.operator.openshift.io
    ("DNSRecord", "ingress.operator.openshift.io"): {
        "api_paths": ["apis/ingress.operator.openshift.io/v1/"],
        "api": "dnsrecords",
    },
    # insights.openshift.io
    ("DataGather", "insights.openshift.io"): {
        "api_paths": ["apis/insights.openshift.io/v1/",
                      "apis/insights.openshift.io/v1alpha2/"],
        "api": "datagathers",
        "namespaced": False,
    },
    # installer.kubesphere.io/v1alpha1
    ("ClusterConfiguration", "installer.kubesphere.io"): {
        "api_paths": ["apis/installer.kubesphere.io/v1alpha1/"],
        "api": "clusterconfigurations",
    },
    # install.istio.io
    ("IstioOperator", "install.istio.io"): {
        "api_paths": ["apis/install.istio.io/v1alpha1/"],
        "api": "istiooperators",
    },
    # instancetype.kubevirt.io
    ("VirtualMachineClusterInstancetype", "instancetype.kubevirt.io"): {
        "api_paths": ["apis/instancetype.kubevirt.io/v1beta1/",
                      "apis/instancetype.kubevirt.io/v1alpha2/"],
        "api": "virtualmachineclusterinstancetypes",
        "namespaced": False,
    },
    ("VirtualMachineClusterPreference", "instancetype.kubevirt.io"): {
        "api_paths": ["apis/instancetype.kubevirt.io/v1beta1/",
                      "apis/instancetype.kubevirt.io/v1alpha2/"],
        "api": "virtualmachineclusterpreferences",
        "namespaced": False,
    },
    ("VirtualMachineInstancetype", "instancetype.kubevirt.io"): {
        "api_paths": ["apis/instancetype.kubevirt.io/v1beta1/",
                      "apis/instancetype.kubevirt.io/v1alpha2/"],
        "api": "virtualmachineinstancetypes",
    },
    ("VirtualMachinePreference", "instancetype.kubevirt.io"): {
        "api_paths": ["apis/instancetype.kubevirt.io/v1beta1/",
                      "apis/instancetype.kubevirt.io/v1alpha2/"],
        "api": "virtualmachinepreferences",
    },
    # intel.com
    ("ClusterPolicy", "intel.com"): {
        "api_paths": ["apis/intel.com/v1alpha1/"],
        "api": "clusterpolicies",
        "namespaced": False,
    },
    ("GPUFirmwareUpdate", "intel.com"): {
        "api_paths": ["apis/intel.com/v1alpha1/"],
        "api": "gpufirmwareupdates",
        "namespaced": False,
    },
    ("GPURecoveryPlan", "intel.com"): {
        "api_paths": ["apis/intel.com/v1alpha1/"],
        "api": "gpurecoveryplans",
        "namespaced": False,
    },
    # internal.kro.run
    ("GraphRevision", "internal.kro.run"): {
        "api_paths": ["apis/internal.kro.run/v1alpha1/"],
        "api": "graphrevisions",
        "namespaced": False,
    },
    # internal.virtualization.deckhouse.io
    ("InternalVirtualizationKubeVirt", "internal.virtualization.deckhouse.io"): {
        "api_paths": ["apis/internal.virtualization.deckhouse.io/v1/"],
        "api": "internalvirtualizationkubevirts",
    },
    ("InternalVirtualizationVirtualMachineInstance", "internal.virtualization.deckhouse.io"): {
        "api_paths": ["apis/internal.virtualization.deckhouse.io/v1/"],
        "api": "internalvirtualizationvirtualmachineinstances",
    },
    ("InternalVirtualizationVirtualMachine", "internal.virtualization.deckhouse.io"): {
        "api_paths": ["apis/internal.virtualization.deckhouse.io/v1/"],
        "api": "internalvirtualizationvirtualmachines",
    },
    # ipam.metal3.io
    ("IPAddress", "ipam.metal3.io"): {
        "api_paths": ["apis/ipam.metal3.io/v1alpha1/"],
        "api": "ipaddresses",
    },
    ("IPClaim", "ipam.metal3.io"): {
        "api_paths": ["apis/ipam.metal3.io/v1alpha1/"],
        "api": "ipclaims",
    },
    ("IPPool", "ipam.metal3.io"): {
        "api_paths": ["apis/ipam.metal3.io/v1alpha1/"],
        "api": "ippools",
    },
    # jaegertracing.io
    ("Jaeger", "jaegertracing.io"): {
        "api_paths": ["apis/jaegertracing.io/v1/"],
        "api": "jaegers",
    },
    # k0rdent.mirantis.com
    ("AccessManagement", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "accessmanagements",
        "namespaced": False,
    },
    ("ClusterAuthentication", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "clusterauthentications",
    },
    ("ClusterDataSource", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "clusterdatasources",
    },
    ("ClusterDeployment", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "clusterdeployments",
    },
    ("ClusterIPAMClaim", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "clusteripamclaims",
    },
    ("ClusterIPAM", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "clusteripams",
    },
    ("ClusterTemplateChain", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "clustertemplatechains",
    },
    ("ClusterTemplate", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "clustertemplates",
    },
    ("Credential", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "credentials",
    },
    ("DataSource", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "datasources",
    },
    ("ManagementBackup", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "managementbackups",
        "namespaced": False,
    },
    ("Management", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "managements",
        "namespaced": False,
    },
    ("MultiClusterService", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "multiclusterservices",
        "namespaced": False,
    },
    ("ProviderInterface", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "providerinterfaces",
        "namespaced": False,
    },
    ("ProviderTemplate", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "providertemplates",
        "namespaced": False,
    },
    ("Region", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "regions",
        "namespaced": False,
    },
    ("Release", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "releases",
        "namespaced": False,
    },
    ("ServiceSet", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "servicesets",
    },
    ("ServiceTemplateChain", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "servicetemplatechains",
    },
    ("ServiceTemplate", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "servicetemplates",
    },
    ("StateManagementProvider", "k0rdent.mirantis.com"): {
        "api_paths": ["apis/k0rdent.mirantis.com/v1beta1/"],
        "api": "statemanagementproviders",
        "namespaced": False,
    },
    # k0smotron.io
    ("Cluster", "k0smotron.io"): {
        "api_paths": ["apis/k0smotron.io/v1beta1/"],
        "api": "clusters",
    },
    ("JoinTokenRequest", "k0smotron.io"): {
        "api_paths": ["apis/k0smotron.io/v1beta1/"],
        "api": "jointokenrequests",
    },
    # k3k.io
    ("Cluster", "k3k.io"): {
        "api_paths": ["apis/k3k.io/v1beta1/",
                      "apis/k3k.io/v1alpha1/"],
        "api": "clusters",
    },
    ("VirtualClusterPolicy", "k3k.io"): {
        "api_paths": ["apis/k3k.io/v1beta1/",
                      "apis/k3k.io/v1alpha1/"],
        "api": "virtualclusterpolicies",
        "namespaced": False,
    },
    # k3s.cattle.io
    ("Addon", "k3s.cattle.io"): {
        "api_paths": ["apis/k3s.cattle.io/v1/"],
        "api": "addons",
    },
    ("ETCDSnapshotFile", "k3s.cattle.io"): {
        "api_paths": ["apis/k3s.cattle.io/v1/"],
        "api": "etcdsnapshotfiles",
        "namespaced": False,
    },
    # k6.io
    ("PrivateLoadZone", "k6.io"): {
        "api_paths": ["apis/k6.io/v1alpha1/"],
        "api": "privateloadzones",
    },
    ("TestRun", "k6.io"): {
        "api_paths": ["apis/k6.io/v1alpha1/"],
        "api": "testruns",
    },
    # k8e.cattle.io
    ("Addon", "k8e.cattle.io"): {
        "api_paths": ["apis/k8e.cattle.io/v1/"],
        "api": "addons",
    },
    ("ETCDSnapshotFile", "k8e.cattle.io"): {
        "api_paths": ["apis/k8e.cattle.io/v1/"],
        "api": "etcdsnapshotfiles",
        "namespaced": False,
    },
    # k8s.cni.cncf.io
    ("NetworkAttachmentDefinition", "k8s.cni.cncf.io"): {
        "api_paths": ["apis/k8s.cni.cncf.io/v1/"],
        "api": "network-attachment-definitions",
    },
    ("IPAMClaim", "k8s.cni.cncf.io"): {
        "api_paths": ["apis/k8s.cni.cncf.io/v1alpha1/"],
        "api": "ipamclaims",
    },
    # k8s.nginx.org
    ("Policy", "k8s.nginx.org"): {
        "api_paths": ["apis/k8s.nginx.org/v1/"],
        "api": "policies",
    },
    ("VirtualServerRoute", "k8s.nginx.org"): {
        "api_paths": ["apis/k8s.nginx.org/v1/"],
        "api": "virtualserverroutes",
    },
    ("VirtualServer", "k8s.nginx.org"): {
        "api_paths": ["apis/k8s.nginx.org/v1/"],
        "api": "virtualservers",
    },
    ("GlobalConfiguration", "k8s.nginx.org"): {
        "api_paths": ["apis/k8s.nginx.org/v1alpha1/"],
        "api": "globalconfigurations",
    },
    ("TransportServer", "k8s.nginx.org"): {
        "api_paths": ["apis/k8s.nginx.org/v1alpha1/"],
        "api": "transportservers",
    },
    # k8s.otterize.com
    ("ClientIntents", "k8s.otterize.com"): {
        "api_paths": ["apis/k8s.otterize.com/v1alpha2/"],
        "api": "clientintents",
    },
    ("KafkaServerConfig", "k8s.otterize.com"): {
        "api_paths": ["apis/k8s.otterize.com/v1alpha2/"],
        "api": "kafkaserverconfigs",
    },
    # k8s.ovn.org
    ("AdminPolicyBasedExternalRoute", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "adminpolicybasedexternalroutes",
        "namespaced": False,
    },
    ("ClusterNetworkConnect", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "clusternetworkconnects",
        "namespaced": False,
    },
    ("ClusterUserDefinedNetwork", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "clusteruserdefinednetworks",
        "namespaced": False,
    },
    ("EgressFirewall", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "egressfirewalls",
    },
    ("EgressIP", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "egressips",
        "namespaced": False,
    },
    ("EgressQoS", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "egressqoses",
    },
    ("EgressService", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "egressservices",
    },
    ("NetworkQoS", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1alpha1/"],
        "api": "networkqoses",
    },
    ("RouteAdvertisements", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "routeadvertisements",
        "namespaced": False,
    },
    ("Uplink", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1alpha1/"],
        "api": "uplinks",
        "namespaced": False,
    },
    ("UplinkState", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1alpha1/"],
        "api": "uplinkstates",
        "namespaced": False,
    },
    ("UserDefinedNetwork", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "userdefinednetworks",
    },
    ("VTEP", "k8s.ovn.org"): {
        "api_paths": ["apis/k8s.ovn.org/v1/"],
        "api": "vteps",
        "namespaced": False,
    },
    # kagent.dev
    ("Agent", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha2/",
                      "apis/kagent.dev/v1alpha1/"],
        "api": "agents",
    },
    ("AgentHarness", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha2/"],
        "api": "agentharnesses",
    },
    ("MCPServer", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha1/"],
        "api": "mcpservers",
    },
    ("Memory", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha1/"],
        "api": "memories",
    },
    ("ModelConfig", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha2/",
                      "apis/kagent.dev/v1alpha1/"],
        "api": "modelconfigs",
    },
    ("ModelProviderConfig", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha2/"],
        "api": "modelproviderconfigs",
    },
    ("RemoteMCPServer", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha2/"],
        "api": "remotemcpservers",
    },
    ("SandboxAgent", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha2/"],
        "api": "sandboxagents",
    },
    ("Team", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha1/"],
        "api": "teams",
    },
    ("ToolServer", "kagent.dev"): {
        "api_paths": ["apis/kagent.dev/v1alpha1/"],
        "api": "toolservers",
    },
    # kai.scheduler
    ("Config", "kai.scheduler"): {
        "api_paths": ["apis/kai.scheduler/v1/"],
        "api": "configs",
        "namespaced": False,
    },
    ("SchedulingShard", "kai.scheduler"): {
        "api_paths": ["apis/kai.scheduler/v1/"],
        "api": "schedulingshards",
        "namespaced": False,
    },
    ("Topology", "kai.scheduler"): {
        "api_paths": ["apis/kai.scheduler/v1alpha1/"],
        "api": "topologies",
        "namespaced": False,
    },
    # kamaji.clastix.io
    ("DataStore", "kamaji.clastix.io"): {
        "api_paths": ["apis/kamaji.clastix.io/v1alpha1/"],
        "api": "datastores",
        "namespaced": False,
    },
    ("KubeconfigGenerator", "kamaji.clastix.io"): {
        "api_paths": ["apis/kamaji.clastix.io/v1alpha1/"],
        "api": "kubeconfiggenerators",
        "namespaced": False,
    },
    ("TenantControlPlane", "kamaji.clastix.io"): {
        "api_paths": ["apis/kamaji.clastix.io/v1alpha1/"],
        "api": "tenantcontrolplanes",
    },
    # kargo.akuity.io
    ("ClusterConfig", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "clusterconfigs",
        "namespaced": False,
    },
    ("ClusterPromotionTask", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "clusterpromotiontasks",
        "namespaced": False,
    },
    ("Freight", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "freights",
    },
    ("Project", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "projects",
        "namespaced": False,
    },
    ("ProjectConfig", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "projectconfigs",
    },
    ("Promotion", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "promotions",
    },
    ("PromotionRequest", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "promotionrequests",
    },
    ("PromotionTask", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "promotiontasks",
    },
    ("Stage", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "stages",
    },
    ("Target", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "targets",
    },
    ("Warehouse", "kargo.akuity.io"): {
        "api_paths": ["apis/kargo.akuity.io/v1alpha1/"],
        "api": "warehouses",
    },
    # kataconfiguration.openshift.io
    ("KataConfig", "kataconfiguration.openshift.io"): {
        "api_paths": ["apis/kataconfiguration.openshift.io/v1/"],
        "api": "kataconfigs",
        "namespaced": False,
    },
    # keda.sh
    ("ClusterTriggerAuthentication", "keda.sh"): {
        "api_paths": ["apis/keda.sh/v1alpha1/"],
        "api": "clustertriggerauthentications",
    },
    ("KedaController", "keda.sh"): {
        "api_paths": ["apis/keda.sh/v1alpha1/"],
        "api": "kedacontrollers",
    },
    ("ScaledJob", "keda.sh"): {
        "api_paths": ["apis/keda.sh/v1alpha1/"],
        "api": "scaledjobs",
    },
    ("ScaledObject", "keda.sh"): {
        "api_paths": ["apis/keda.sh/v1alpha1/"],
        "api": "scaledobjects",
    },
    ("TriggerAuthentication", "keda.sh"): {
        "api_paths": ["apis/keda.sh/v1alpha1/"],
        "api": "triggerauthentications",
    },
    # kepler.system.sustainable.computing.io
    ("Kepler", "kepler.system.sustainable.computing.io"): {
        "api_paths": ["apis/kepler.system.sustainable.computing.io/v1alpha1/"],
        "api": "keplers",
        "namespaced": False,
    },
    # kiali.io
    ("Kiali", "kiali.io"): {
        "api_paths": ["apis/kiali.io/v1alpha1/"],
        "api": "kialis",
    },
    ("OSSMConsole", "kiali.io"): {
        "api_paths": ["apis/kiali.io/v1alpha1/"],
        "api": "ossmconsoles",
    },
    # kibana.k8s.elastic.co
    ("Kibana", "kibana.k8s.elastic.co"): {
        "api_paths": ["apis/kibana.k8s.elastic.co/v1/"],
        "api": "kibanas",
    },
    # kilo.squat.ai
    ("Peer", "kilo.squat.ai"): {
        "api_paths": ["apis/kilo.squat.ai/v1alpha1/"],
        "api": "peers",
        "namespaced": False,
    },
    # kro.run
    ("ResourceGraphDefinition", "kro.run"): {
        "api_paths": ["apis/kro.run/v1alpha1/"],
        "api": "resourcegraphdefinitions",
        "namespaced": False,
    },
    # kubeai.org
    ("Model", "kubeai.org"): {
        "api_paths": ["apis/kubeai.org/v1/"],
        "api": "models",
    },
    # kubeapps.com
    ("AppRepository", "kubeapps.com"): {
        "api_paths": ["apis/kubeapps.com/v1alpha1/"],
        "api": "apprepositories",
    },
    # kubefledged.io
    ("ImageCache", "kubefledged.io"): {
        "api_paths": ["apis/kubefledged.io/v1alpha2/"],
        "api": "imagecaches",
    },
    # kubeflow.org
    ("Experiment", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1beta1/"],
        "api": "experiments",
    },
    ("JAXJob", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/"],
        "api": "jaxjobs",
    },
    ("MPIJob", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v2beta1/",
                      "apis/kubeflow.org/v1/"],
        "api": "mpijobs",
    },
    ("MXJob", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/"],
        "api": "mxjobs",
    },
    ("Notebook", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/"],
        "api": "notebooks",
    },
    ("PaddleJob", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/"],
        "api": "paddlejobs",
    },
    ("PodDefault", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1alpha1/"],
        "api": "poddefaults",
    },
    ("Profile", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/",
                      "apis/kubeflow.org/v1beta1/"],
        "api": "profiles",
        "namespaced": False,
    },
    ("PVCViewer", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1alpha1/"],
        "api": "pvcviewers",
    },
    ("PyTorchJob", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/"],
        "api": "pytorchjobs",
    },
    ("ScheduledWorkflow", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1beta1/"],
        "api": "scheduledworkflows",
    },
    ("Suggestion", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1beta1/",
                      "apis/kubeflow.org/v1alpha3/"],
        "api": "suggestions",
    },
    ("TFJob", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/"],
        "api": "tfjobs",
    },
    ("Trial", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1beta1/",
                      "apis/kubeflow.org/v1alpha3/"],
        "api": "trials",
    },
    ("Viewer", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1beta1/",
                      "apis/kubeflow.org/v1alpha3/"],
        "api": "viewers",
    },
    ("WorkspaceKind", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1beta1/"],
        "api": "workspacekinds",
        "namespaced": False,
    },
    ("Workspace", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1beta1/"],
        "api": "workspaces",
    },
    # kubekey.kubesphere.io
    ("Inventory", "kubekey.kubesphere.io"): {
        "api_paths": ["apis/kubekey.kubesphere.io/v1/"],
        "api": "inventories",
    },
    ("Playbook", "kubekey.kubesphere.io"): {
        "api_paths": ["apis/kubekey.kubesphere.io/v1/"],
        "api": "playbooks",
    },
    # kubeovn.io
    ("BgpConf", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "bgp-confs",
        "namespaced": False,
    },
    ("Configuration", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "configurations",
    },
    ("DNSNameResolver", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "dnsnameresolvers",
        "namespaced": False,
    },
    ("EvpnConf", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "evpn-confs",
        "namespaced": False,
    },
    ("HtbQos", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "htbqoses",
        "namespaced": False,
    },
    ("IP", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "ips",
        "namespaced": False,
    },
    ("IPPool", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "ippools",
        "namespaced": False,
    },
    ("IptablesDnatRule", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "iptables-dnat-rules",
        "namespaced": False,
    },
    ("IptablesEIP", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "iptables-eips",
        "namespaced": False,
    },
    ("IptablesFIPRule", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "iptables-fip-rules",
        "namespaced": False,
    },
    ("IptablesSnatRule", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "iptables-snat-rules",
        "namespaced": False,
    },
    ("OvnDnatRule", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "ovn-dnat-rules",
        "namespaced": False,
    },
    ("OvnEip", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "ovn-eips",
        "namespaced": False,
    },
    ("OvnFip", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "ovn-fips",
        "namespaced": False,
    },
    ("OvnSnatRule", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "ovn-snat-rules",
        "namespaced": False,
    },
    ("ProviderNetwork", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "provider-networks",
        "namespaced": False,
    },
    ("QoSPolicy", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "qos-policies",
        "namespaced": False,
    },
    ("SecurityGroup", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "security-groups",
        "namespaced": False,
    },
    ("Subnet", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "subnets",
        "namespaced": False,
    },
    ("SwitchLBRule", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "switch-lb-rules",
        "namespaced": False,
    },
    ("Vip", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "vips",
        "namespaced": False,
    },
    ("Vlan", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "vlans",
        "namespaced": False,
    },
    ("Vpc", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "vpcs",
        "namespaced": False,
    },
    ("VpcDns", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "vpc-dnses",
        "namespaced": False,
    },
    ("VpcEgressGateway", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "vpc-egress-gateways",
    },
    ("VpcNatGateway", "kubeovn.io"): {
        "api_paths": ["apis/kubeovn.io/v1/"],
        "api": "vpc-nat-gateways",
        "namespaced": False,
    },
    # kubernetesconfiguration.azure.com
    ("Extension", "kubernetesconfiguration.azure.com"): {
        "api_paths": ["apis/kubernetesconfiguration.azure.com/v1api20230501/"],
        "api": "extensions",
    },
    # kubescape.io
    ("RuntimeRuleAlertBinding", "kubescape.io"): {
        "api_paths": ["apis/kubescape.io/v1/"],
        "api": "runtimerulealertbindings",
        "namespaced": False,
    },
    ("OperatorCommand", "kubescape.io"): {
        "api_paths": ["apis/kubescape.io/v1alpha1/"],
        "api": "operatorcommands",
    },
    # kubevirt.io
    ("KubeVirt", "kubevirt.io"): {
        "api_paths": ["apis/kubevirt.io/v1/"],
        "api": "kubevirts",
    },
    ("VirtualMachineInstanceMigration", "kubevirt.io"): {
        "api_paths": ["apis/kubevirt.io/v1/"],
        "api": "virtualmachineinstancemigrations",
    },
    ("VirtualMachineInstancePreset", "kubevirt.io"): {
        "api_paths": ["apis/kubevirt.io/v1/"],
        "api": "virtualmachineinstancepresets",
        "deprecated": "kubevirt/v1",
        "unavailable": "kubevirt/v2",
    },
    ("VirtualMachineInstanceReplicaSet", "kubevirt.io"): {
        "api_paths": ["apis/kubevirt.io/v1/"],
        "api": "virtualmachineinstancereplicasets",
    },
    ("VirtualMachineInstance", "kubevirt.io"): {
        "api_paths": ["apis/kubevirt.io/v1/"],
        "api": "virtualmachineinstances",
    },
    ("VirtualMachine", "kubevirt.io"): {
        "api_paths": ["apis/kubevirt.io/v1/"],
        "api": "virtualmachines",
    },
    # kuik.enix.io
    ("CachedImage", "kuik.enix.io"): {
        "api_paths": ["apis/kuik.enix.io/v1alpha1/"],
        "api": "cachedimages",
        "namespaced": False,
    },
    ("Repository", "kuik.enix.io"): {
        "api_paths": ["apis/kuik.enix.io/v1alpha1/"],
        "api": "repositories",
        "namespaced": False,
    },
    # kustomize.toolkit.fluxcd.io
    ("Kustomization", "kustomize.toolkit.fluxcd.io"): {
        "api_paths": ["apis/kustomize.toolkit.fluxcd.io/v1/",
                      "apis/kustomize.toolkit.fluxcd.io/v1beta2/"],
        "api": "kustomizations",
    },
    # kyverno.io
    ("AdmissionReport", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v1alpha2/"],
        "api": "admissionreports",
    },
    ("BackgroundScanReport", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v1alpha2/"],
        "api": "backgroundscanreports",
    },
    ("CleanupPolicy", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v2alpha1/"],
        "api": "cleanuppolicies",
    },
    ("ClusterAdmissionReport", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v1alpha2/"],
        "api": "clusteradmissionreports",
        "namespaced": False,
    },
    ("ClusterBackgroundScanReport", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v1alpha2/"],
        "api": "clusterbackgroundscanreports",
        "namespaced": False,
    },
    ("ClusterCleanupPolicy", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v2alpha1/"],
        "api": "clustercleanuppolicies",
        "namespaced": False,
    },
    ("ClusterPolicy", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v1/"],
        "api": "clusterpolicies",
        "namespaced": False,
    },
    ("GenerateRequest", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v1/"],
        "api": "generaterequests",
    },
    ("GlobalContextEntry", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v2alpha1/"],
        "api": "globalcontextentries",
        "namespaced": False,
    },
    ("Policy", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v1/"],
        "api": "policies",
    },
    ("PolicyException", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/",
                      "apis/kyverno.io/v2alpha1/"],
        "api": "policyexceptions",
    },
    ("UpdateRequest", "kyverno.io"): {
        "api_paths": ["apis/kyverno.io/v2/"],
        "api": "updaterequests",
    },
    # lib.projectsveltos.io
    ("AccessRequest", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "accessrequests",
    },
    ("ClassifierReport", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "classifierreports",
    },
    ("Classifier", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "classifiers",
        "namespaced": False,
    },
    ("ClusterHealthCheck", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "clusterhealthchecks",
        "namespaced": False,
    },
    ("ClusterSet", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "clustersets",
        "namespaced": False,
    },
    ("ConfigurationBundle", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "configurationbundles",
    },
    ("ConfigurationGroup", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "configurationgroups",
    },
    ("DebuggingConfiguration", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "debuggingconfigurations",
        "namespaced": False,
    },
    ("EventReport", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "eventreports",
    },
    ("EventSource", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "eventsources",
        "namespaced": False,
    },
    ("EventTrigger", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "eventtriggers",
        "namespaced": False,
    },
    ("HealthCheckReport", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "healthcheckreports",
    },
    ("HealthCheck", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "healthchecks",
        "namespaced": False,
    },
    ("ReloaderReport", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "reloaderreports",
    },
    ("Reloader", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "reloaders",
        "namespaced": False,
    },
    ("ResourceSummary", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "resourcesummaries",
    },
    ("RoleRequest", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "rolerequests",
        "namespaced": False,
    },
    ("Set", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "sets",
    },
    ("SveltosCluster", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "sveltosclusters",
    },
    ("SveltosLicense", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "sveltoslicenses",
        "namespaced": False,
    },
    ("Techsupport", "lib.projectsveltos.io"): {
        "api_paths": ["apis/lib.projectsveltos.io/v1beta1/"],
        "api": "techsupports",
        "namespaced": False,
    },
    # linkerd.io
    ("ServiceProfile", "linkerd.io"): {
        "api_paths": ["apis/linkerd.io/v1alpha2/"],
        "api": "serviceprofiles",
    },
    # llm-d.ai
    ("InferenceModelRewrite", "llm-d.ai"): {
        "api_paths": ["apis/llm-d.ai/v1alpha2/"],
        "api": "inferencemodelrewrites",
    },
    ("InferenceObjective", "llm-d.ai"): {
        "api_paths": ["apis/llm-d.ai/v1alpha2/"],
        "api": "inferenceobjectives",
    },
    # loadbalancer.harvesterhci.io
    ("IPPool", "loadbalancer.harvesterhci.io"): {
        "api_paths": ["apis/loadbalancer.harvesterhci.io/v1beta1/"],
        "api": "ippools",
        "namespaced": False,
    },
    ("LoadBalancer", "loadbalancer.harvesterhci.io"): {
        "api_paths": ["apis/loadbalancer.harvesterhci.io/v1beta1/"],
        "api": "loadbalancers",
    },
    # logging-extensions.banzaicloud.io
    ("EventTailer", "logging-extensions.banzaicloud.io"): {
        "api_paths": ["apis/logging-extensions.banzaicloud.io/v1alpha1/"],
        "api": "eventtailers",
        "namespaced": False,
    },
    ("HostTailer", "logging-extensions.banzaicloud.io"): {
        "api_paths": ["apis/logging-extensions.banzaicloud.io/v1alpha1/"],
        "api": "hosttailers",
    },
    # logging.banzaicloud.io
    ("ClusterFlow", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "clusterflows",
    },
    ("ClusterOutput", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "clusteroutputs",
    },
    ("Flow", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "flows",
    },
    ("FluentbitAgent", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "fluentbitagents",
        "namespaced": False,
    },
    ("FluentdConfig", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "fluentdconfigs",
    },
    ("Logging", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "loggings",
        "namespaced": False,
    },
    ("Output", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "outputs",
    },
    ("LoggingRoute", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "loggingroutes",
        "namespaced": False,
    },
    ("NodeAgent", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "nodeagents",
        "namespaced": False,
    },
    ("SyslogNGClusterFlow", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "syslogngclusterflows",
    },
    ("SyslogNGClusterOutput", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "syslogngclusteroutputs",
    },
    ("SyslogNGConfig", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "syslogngconfigs",
    },
    ("SyslogNGFlow", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "syslogngflows",
    },
    ("SyslogNGOutput", "logging.banzaicloud.io"): {
        "api_paths": ["apis/logging.banzaicloud.io/v1beta1/"],
        "api": "syslogngoutputs",
    },
    # logging.logging.opstreelabs.in
    ("Elasticsearch", "logging.logging.opstreelabs.in"): {
        "api_paths": ["apis/logging.logging.opstreelabs.in/v1beta1/"],
        "api": "elasticsearches",
    },
    ("Fluentd", "logging.logging.opstreelabs.in"): {
        "api_paths": ["apis/logging.logging.opstreelabs.in/v1beta1/"],
        "api": "fluentds",
    },
    ("IndexLifeCycle", "logging.logging.opstreelabs.in"): {
        "api_paths": ["apis/logging.logging.opstreelabs.in/v1beta1/"],
        "api": "indexlifecycles",
    },
    ("IndexTemplate", "logging.logging.opstreelabs.in"): {
        "api_paths": ["apis/logging.logging.opstreelabs.in/v1beta1/"],
        "api": "indextemplates",
    },
    ("Kibana", "logging.logging.opstreelabs.in"): {
        "api_paths": ["apis/logging.logging.opstreelabs.in/v1beta1/"],
        "api": "kibanas",
    },
    # logging.openshift.io
    ("LogFileMetricExporter", "logging.openshift.io"): {
        "api_paths": ["apis/logging.openshift.io/v1alpha1/"],
        "api": "logfilemetricexporters",
    },
    # logstash.k8s.elastic.co
    ("Logstash", "logstash.k8s.elastic.co"): {
        "api_paths": ["apis/logstash.k8s.elastic.co/v1alpha1/"],
        "api": "logstashes",
    },
    # loki.grafana.com
    ("AlertingRule", "loki.grafana.com"): {
        "api_paths": ["apis/loki.grafana.com/v1/"],
        "api": "alertingrules",
    },
    ("LokiStack", "loki.grafana.com"): {
        "api_paths": ["apis/loki.grafana.com/v1/"],
        "api": "lokistacks",
    },
    ("RecordingRule", "loki.grafana.com"): {
        "api_paths": ["apis/loki.grafana.com/v1/"],
        "api": "recordingrules",
    },
    ("RulerConfig", "loki.grafana.com"): {
        "api_paths": ["apis/loki.grafana.com/v1/"],
        "api": "rulerconfigs",
    },
    # longhorn.io
    ("BackingImageDataSource", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "backingimagedatasources",
    },
    ("BackingImageManager", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "backingimagemanagers",
    },
    ("BackingImage", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "backingimages",
    },
    ("BackupBackingImage", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "backupbackingimages",
    },
    ("Backup", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "backups",
    },
    ("BackupTarget", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "backuptargets",
    },
    ("BackupVolume", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "backupvolumes",
    },
    ("Engine", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "engines",
    },
    ("EngineFrontend", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "enginefrontends",
    },
    ("EngineImage", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "engineimages",
    },
    ("InstanceManager", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "instancemanagers",
    },
    ("InstanceManagerUpgrade", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "instancemanagerupgrades",
    },
    ("InstanceManagerUpgradeControl", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "instancemanagerupgradecontrols",
    },
    ("LHNode", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "lhnodes",
    },
    ("Node", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "nodes",
    },
    ("Orphan", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "orphans",
    },
    ("RecurringJob", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "recurringjobs",
    },
    ("Replica", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "replicas",
    },
    ("Setting", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "settings",
    },
    ("Shard", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "shards",
    },
    ("ShardGroup", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "shardgroups",
    },
    ("ShareManager", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "sharemanagers",
    },
    ("Snapshot", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "snapshots",
    },
    ("SnapshotGroup", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "snapshotgroups",
    },
    ("SupportBundle", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "supportbundles",
    },
    ("SystemBackup", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "systembackups",
    },
    ("SystemRestore", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "systemrestores",
    },
    ("VolumeAttachment", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "volumeattachments",
    },
    ("Volume", "longhorn.io"): {
        "api_paths": ["apis/longhorn.io/v1beta2/"],
        "api": "volumes",
    },
    # production-stack.vllm.ai
    ("LoraAdapter", "production-stack.vllm.ai"): {
        "api_paths": ["apis/production-stack.vllm.ai/v1alpha1/"],
        "api": "loraadapters",
    },
    # lvm.topolvm.io
    ("LVMCluster", "lvm.topolvm.io"): {
        "api_paths": ["apis/lvm.topolvm.io/v1alpha1/"],
        "api": "lvmclusters",
    },
    ("LVMVolumeGroupNodeStatus", "lvm.topolvm.io"): {
        "api_paths": ["apis/lvm.topolvm.io/v1alpha1/"],
        "api": "lvmvolumegroupnodestatuses",
    },
    ("LVMVolumeGroup", "lvm.topolvm.io"): {
        "api_paths": ["apis/lvm.topolvm.io/v1alpha1/"],
        "api": "lvmvolumegroups",
    },
    # machine.openshift.io
    ("ControlPlaneMachineSet", "machine.openshift.io"): {
        "api_paths": ["apis/machine.openshift.io/v1/"],
        "api": "controlplanemachinesets",
    },
    ("MachineHealthCheck", "machine.openshift.io"): {
        "api_paths": ["apis/machine.openshift.io/v1beta1/"],
        "api": "machinehealthchecks",
    },
    ("Machine", "machine.openshift.io"): {
        "api_paths": ["apis/machine.openshift.io/v1beta1/"],
        "api": "machines",
    },
    ("MachineSet", "machine.openshift.io"): {
        "api_paths": ["apis/machine.openshift.io/v1beta1/"],
        "api": "machinesets",
    },
    # machineconfiguration.openshift.io
    ("ContainerRuntimeConfig", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/"],
        "api": "containerruntimeconfigs",
        "namespaced": False,
    },
    ("ControllerConfig", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/"],
        "api": "controllerconfigs",
        "namespaced": False,
    },
    ("InternalReleaseImage", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/"],
        "api": "internalreleaseimages",
        "namespaced": False,
    },
    ("KubeletConfig", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/"],
        "api": "kubeletconfigs",
        "namespaced": False,
    },
    ("MachineConfigNode", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/",
                      "apis/machineconfiguration.openshift.io/v1alpha1/"],
        "api": "machineconfignodes",
        "namespaced": False,
    },
    ("MachineConfigPool", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/"],
        "api": "machineconfigpools",
        "namespaced": False,
    },
    ("MachineConfig", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/"],
        "api": "machineconfigs",
        "namespaced": False,
    },
    ("MachineOSBuild", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/",
                      "apis/machineconfiguration.openshift.io/v1alpha1/"],
        "api": "machineosbuilds",
        "namespaced": False,
    },
    ("MachineOSConfig", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/",
                      "apis/machineconfiguration.openshift.io/v1alpha1/"],
        "api": "machineosconfigs",
        "namespaced": False,
    },
    ("OSImageStream", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/"],
        "api": "osimagestreams",
        "namespaced": False,
    },
    ("PinnedImageSet", "machineconfiguration.openshift.io"): {
        "api_paths": ["apis/machineconfiguration.openshift.io/v1/",
                      "apis/machineconfiguration.openshift.io/v1alpha1/"],
        "api": "pinnedimagesets",
        "namespaced": False,
    },
    # machine.sapcloud.io
    ("AlicloudMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "alicloudmachineclasses",
    },
    ("AWSMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "awsmachineclasses",
    },
    ("AzureMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "azuremachineclasses",
    },
    ("GCPMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "gcpmachineclasses",
    },
    ("MachineDeployment", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "machinedeployments",
    },
    ("Machine", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "machines",
    },
    ("MachineSet", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "machinesets",
    },
    ("OpenStackMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "openstackmachineclasses",
    },
    ("PacketMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "packetmachineclasses",
    },
    ("VsphereMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "vspheremachineclasses",
    },
    ("YandexMachineClass", "machine.sapcloud.io"): {
        "api_paths": ["apis/machine.sapcloud.io/v1alpha1/"],
        "api": "yandexmachineclasses",
    },
    # machinelearning.seldon.io
    ("SeldonDeployment", "machinelearning.seldon.io"): {
        "api_paths": ["apis/machinelearning.seldon.io/v1/"],
        "api": "seldondeployments",
    },
    # management.cattle.io
    ("APIService", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "apiservices",
        "namespaced": False,
    },
    ("AuthConfig", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "authconfigs",
        "namespaced": False,
    },
    ("Catalog", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "catalogs",
        "namespaced": False,
    },
    ("CatalogTemplate", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "catalogtemplates",
    },
    ("CatalogTemplateVersion", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "catalogtemplateversions",
    },
    ("ClusterCatalog", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "clustercatalogs",
    },
    ("ClusterProxyConfig", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "clusterproxyconfigs",
    },
    ("ClusterRegistrationToken", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "clusterregistrationtokens",
    },
    ("ClusterRoleTemplateBinding", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "clusterroletemplatebindings",
    },
    ("Cluster", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "clusters",
        "namespaced": False,
    },
    ("ClusterTemplateRevision", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "clustertemplaterevisions",
    },
    ("ClusterTemplate", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "clustertemplates",
    },
    ("ComposeConfig", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "composeconfigs",
        "namespaced": False,
    },
    ("DynamicSchema", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "dynamicschemas",
        "namespaced": False,
    },
    ("EtcdBackup", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "etcdbackups",
    },
    ("Feature", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "features",
        "namespaced": False,
    },
    ("FleetWorkspace", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "fleetworkspaces",
        "namespaced": False,
    },
    ("GlobalRoleBinding", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "globalrolebindings",
        "namespaced": False,
    },
    ("GlobalRole", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "globalroles",
        "namespaced": False,
    },
    ("GroupMember", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "groupmembers",
        "namespaced": False,
    },
    ("Group", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "groups",
        "namespaced": False,
    },
    ("KontainerDriver", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "kontainerdrivers",
        "namespaced": False,
    },
    ("ManagedChart", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "managedcharts",
    },
    ("MultiClusterAppRevision", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "multiclusterapprevisions",
    },
    ("MultiClusterApp", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "multiclusterapps",
    },
    ("NodeDriver", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "nodedrivers",
        "namespaced": False,
    },
    ("NodePool", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "nodepools",
    },
    ("Node", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "nodes",
    },
    ("NodeTemplate", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "nodetemplates",
    },
    ("OIDCClient", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "oidcclients",
        "namespaced": False,
    },
    ("PodSecurityAdmissionConfigurationTemplate", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "podsecurityadmissionconfigurationtemplates",
        "namespaced": False,
    },
    ("Preference", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "preferences",
    },
    ("ProjectCatalog", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "projectcatalogs",
    },
    ("ProjectNetworkPolicy", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "projectnetworkpolicies",
    },
    ("ProjectRoleTemplateBinding", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "projectroletemplatebindings",
    },
    ("Project", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "projects",
    },
    ("ProxyEndpoint", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "proxyendpoints",
        "namespaced": False,
    },
    ("RancherUserNotification", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "rancherusernotifications",
        "namespaced": False,
    },
    ("RkeAddon", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "rkeaddons",
    },
    ("RkeK8sServiceOption", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "rkek8sserviceoptions",
    },
    ("RkeK8sSystemImage", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "rkek8ssystemimages",
    },
    ("RoleTemplate", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "roletemplates",
        "namespaced": False,
    },
    ("SamlToken", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "samltokens",
    },
    ("Setting", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "settings",
        "namespaced": False,
    },
    ("TemplateContent", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "templatecontents",
        "namespaced": False,
    },
    ("Template", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "templates",
        "namespaced": False,
    },
    ("TemplateVersion", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "templateversions",
        "namespaced": False,
    },
    ("Token", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "tokens",
        "namespaced": False,
    },
    ("UserAttribute", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "userattributes",
        "namespaced": False,
    },
    ("User", "management.cattle.io"): {
        "api_paths": ["apis/management.cattle.io/v3/"],
        "api": "users",
        "namespaced": False,
    },
    # management.loft.sh
    ("Announcement", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "announcements",
        "namespaced": False,
    },
    ("App", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "apps",
        "namespaced": False,
    },
    ("ClusterAccess", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "clusteraccesses",
        "namespaced": False,
    },
    ("ClusterRoleTemplate", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "clusterroletemplates",
        "namespaced": False,
    },
    ("Cluster", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "clusters",
        "namespaced": False,
    },
    ("Event", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "events",
        "namespaced": False,
    },
    ("Feature", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "features",
        "namespaced": False,
    },
    ("PolicyViolation", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "policyviolations",
        "namespaced": False,
    },
    ("Project", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "projects",
        "namespaced": False,
    },
    ("ProjectSecret", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "projectsecrets",
    },
    ("SharedSecret", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "sharedsecrets",
    },
    ("SpaceConstraint", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "spaceconstraints",
        "namespaced": False,
    },
    ("SpaceInstance", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "spaceinstances",
    },
    ("SpaceTemplate", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "spacetemplates",
        "namespaced": False,
    },
    ("Task", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "tasks",
        "namespaced": False,
    },
    ("Team", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "teams",
        "namespaced": False,
    },
    ("User", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "users",
        "namespaced": False,
    },
    ("VirtualClusterInstance", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "virtualclusterinstances",
    },
    ("VirtualClusterTemplate", "management.loft.sh"): {
        "api_paths": ["apis/management.loft.sh/v1/"],
        "api": "virtualclustertemplates",
        "namespaced": False,
    },
    # maps.k8s.elastic.co
    ("ElasticMapsServer", "maps.k8s.elastic.co"): {
        "api_paths": ["apis/maps.k8s.elastic.co/v1alpha1/"],
        "api": "elasticmapsservers",
    },
    # messaging.knative.dev
    ("Channel", "messaging.knative.dev"): {
        "api_paths": ["apis/messaging.knative.dev/v1/"],
        "api": "channels",
    },
    ("InMemoryChannel", "messaging.knative.dev"): {
        "api_paths": ["apis/messaging.knative.dev/v1/"],
        "api": "inmemorychannels",
    },
    ("Subscription", "messaging.knative.dev"): {
        "api_paths": ["apis/messaging.knative.dev/v1/"],
        "api": "subscriptions",
    },
    # metal.harvesterhci.io
    ("AddressPool", "metal.harvesterhci.io"): {
        "api_paths": ["apis/metal.harvesterhci.io/v1alpha1/"],
        "api": "addresspools",
    },
    ("Cluster", "metal.harvesterhci.io"): {
        "api_paths": ["apis/metal.harvesterhci.io/v1alpha1/"],
        "api": "clusters",
    },
    ("Inventory", "metal.harvesterhci.io"): {
        "api_paths": ["apis/metal.harvesterhci.io/v1alpha1/"],
        "api": "inventories",
    },
    ("InventoryTemplate", "metal.harvesterhci.io"): {
        "api_paths": ["apis/metal.harvesterhci.io/v1alpha1/"],
        "api": "inventorytemplates",
    },
    ("NestedCluster", "metal.harvesterhci.io"): {
        "api_paths": ["apis/metal.harvesterhci.io/v1alpha1/"],
        "api": "nestedclusters",
    },
    # metal3.io
    ("BareMetalHost", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "baremetalhosts",
    },
    ("BMCEventSubscription", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "bmceventsubscriptions",
    },
    ("DataImage", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "dataimages",
    },
    ("FirmwareSchema", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "firmwareschemas",
    },
    ("HardwareData", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "hardwaredata",
    },
    ("HostClaim", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "hostclaims",
    },
    ("HostDeployPolicy", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "hostdeploypolicies",
    },
    ("HostFirmwareComponents", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "hostfirmwarecomponents",
    },
    ("HostFirmwareSettings", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "hostfirmwaresettings",
    },
    ("HostUpdatePolicy", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "hostupdatepolicies",
    },
    ("PreprovisioningImage", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "preprovisioningimages",
    },
    ("Provisioning", "metal3.io"): {
        "api_paths": ["apis/metal3.io/v1alpha1/"],
        "api": "provisionings",
        "namespaced": False,
    },
    # metallb.io
    ("BFDProfile", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "bfdprofiles",
    },
    ("BGPAdvertisement", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "bgpadvertisements",
    },
    ("BGPPeer", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta2/"],
        "api": "bgppeers",
    },
    ("Community", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "communities",
    },
    ("ConfigurationState", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "configurationstates",
    },
    ("IPAddressPool", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "ipaddresspools",
    },
    ("L2Advertisement", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "l2advertisements",
    },
    ("ServiceBGPStatus", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "servicebgpstatuses",
    },
    ("ServiceL2Status", "metallb.io"): {
        "api_paths": ["apis/metallb.io/v1beta1/"],
        "api": "servicel2statuses",
    },
    # migrations.kubevirt.io
    ("MigController", "migrations.kubevirt.io"): {
        "api_paths": ["apis/migrations.kubevirt.io/v1alpha1/"],
        "api": "migcontrollers",
    },
    # migration.harvesterhci.io
    ("OpenstackSource", "migration.harvesterhci.io"): {
        "api_paths": ["apis/migration.harvesterhci.io/v1beta1/"],
        "api": "openstacksources",
    },
    ("OvaSource", "migration.harvesterhci.io"): {
        "api_paths": ["apis/migration.harvesterhci.io/v1beta1/"],
        "api": "ovasources",
    },
    ("VirtualMachineImport", "migration.harvesterhci.io"): {
        "api_paths": ["apis/migration.harvesterhci.io/v1beta1/"],
        "api": "virtualmachineimports",
    },
    ("VmwareSource", "migration.harvesterhci.io"): {
        "api_paths": ["apis/migration.harvesterhci.io/v1beta1/"],
        "api": "vmwaresources",
    },
    # migrations.kubevirt.io
    ("MigrationPolicy", "migrations.kubevirt.io"): {
        "api_paths": ["apis/migrations.kubevirt.io/v1alpha1/"],
        "api": "migrationpolicies",
        "namespaced": False,
    },
    # minio.min.io
    ("Tenant", "minio.min.io"): {
        "api_paths": ["apis/minio.min.io/v2/"],
        "api": "tenants",
    },
    # mlops.seldon.io
    ("Experiment", "mlops.seldon.io"): {
        "api_paths": ["apis/mlops.seldon.io/v1alpha1/"],
        "api": "experiments",
    },
    ("Model", "mlops.seldon.io"): {
        "api_paths": ["apis/mlops.seldon.io/v1alpha1/"],
        "api": "models",
    },
    ("Pipeline", "mlops.seldon.io"): {
        "api_paths": ["apis/mlops.seldon.io/v1alpha1/"],
        "api": "pipelines",
    },
    ("SeldonConfig", "mlops.seldon.io"): {
        "api_paths": ["apis/mlops.seldon.io/v1alpha1/"],
        "api": "seldonconfigs",
    },
    ("SeldonRuntime", "mlops.seldon.io"): {
        "api_paths": ["apis/mlops.seldon.io/v1alpha1/"],
        "api": "seldonruntimes",
    },
    ("ServerConfig", "mlops.seldon.io"): {
        "api_paths": ["apis/mlops.seldon.io/v1alpha1/"],
        "api": "serverconfigs",
    },
    ("Server", "mlops.seldon.io"): {
        "api_paths": ["apis/mlops.seldon.io/v1alpha1/"],
        "api": "servers",
    },
    # monitoring.coreos.com
    ("Alertmanager", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1/"],
        "api": "alertmanagers",
    },
    ("AlertmanagerConfig", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1beta1/",
                      "apis/monitoring.coreos.com/v1alpha1/"],
        "api": "alertmanagerconfigs",
    },
    ("PodMonitor", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1/"],
        "api": "podmonitors",
    },
    ("Probe", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1/"],
        "api": "probes",
    },
    ("Prometheus", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1/"],
        "api": "prometheuses",
    },
    ("PrometheusAgent", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1alpha1/"],
        "api": "prometheusagents",
    },
    ("PrometheusRule", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1/"],
        "api": "prometheusrules",
    },
    ("ScrapeConfig", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1alpha1/"],
        "api": "scrapeconfigs",
    },
    ("ServiceMonitor", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1/"],
        "api": "servicemonitors",
    },
    ("ThanosRuler", "monitoring.coreos.com"): {
        "api_paths": ["apis/monitoring.coreos.com/v1/"],
        "api": "thanosrulers",
    },
    # monitoring.rhobs
    ("Alertmanager", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1/"],
        "api": "alertmanagers",
    },
    ("PodMonitor", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1/"],
        "api": "podmonitors",
    },
    ("Probe", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1/"],
        "api": "probes",
    },
    ("Prometheus", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1/"],
        "api": "prometheuses",
    },
    ("PrometheusRule", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1/"],
        "api": "prometheusrules",
    },
    ("ServiceMonitor", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1/"],
        "api": "servicemonitors",
    },
    ("ThanosRuler", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1/"],
        "api": "thanosrulers",
    },
    ("AlertmanagerConfig", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1alpha1/"],
        "api": "alertmanagerconfigs",
    },
    ("MonitoringStack", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1alpha1/"],
        "api": "monitoringstacks",
    },
    ("PrometheusAgent", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1alpha1/"],
        "api": "prometheusagents",
    },
    ("ScrapeConfig", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1alpha1/"],
        "api": "scrapeconfigs",
    },
    ("ThanosQuerier", "monitoring.rhobs"): {
        "api_paths": ["apis/monitoring.rhobs/v1alpha1/"],
        "api": "thanosqueriers",
    },
    # mtq.kubevirt.io
    ("MTQ", "mtq.kubevirt.io"): {
        "api_paths": ["apis/mtq.kubevirt.io/v1alpha1/"],
        "api": "mtqs",
        "namespaced": False,
    },
    # multicluster.agones.dev
    ("GameServerAllocationPolicy", "multicluster.agones.dev"): {
        "api_paths": ["apis/multicluster.agones.dev/v1/"],
        "api": "gameserverallocationpolicies",
    },
    # mutations.gatekeeper.sh
    ("ModifySet", "mutations.gatekeeper.sh"): {
        "api_paths": ["apis/mutations.gatekeeper.sh/v1/"],
        "api": "modifyset",
        "namespaced": False,
    },
    ("Assign", "mutations.gatekeeper.sh"): {
        "api_paths": ["apis/mutations.gatekeeper.sh/v1/"],
        "api": "assign",
        "namespaced": False,
    },
    ("AssignMetadata", "mutations.gatekeeper.sh"): {
        "api_paths": ["apis/mutations.gatekeeper.sh/v1/"],
        "api": "assignmetadata",
        "namespaced": False,
    },
    ("AssignImage", "mutations.gatekeeper.sh"): {
        "api_paths": ["apis/mutations.gatekeeper.sh/v1alpha1/"],
        "api": "assignimage",
        "namespaced": False,
    },
    # monitoring.openshift.io
    ("AlertingRule", "monitoring.openshift.io"): {
        "api_paths": ["apis/monitoring.openshift.io/v1/"],
        "api": "alertingrules",
    },
    ("AlertRelabelConfig", "monitoring.openshift.io"): {
        "api_paths": ["apis/monitoring.openshift.io/v1/"],
        "api": "alertrelabelconfigs",
    },
    # network.azure.com
    ("VirtualNetwork", "network.azure.com"): {
        "api_paths": ["apis/network.azure.com/v1api20201101/"],
        "api": "virtualnetworks",
    },
    ("VirtualNetworksSubnet", "network.azure.com"): {
        "api_paths": ["apis/network.azure.com/v1api20201101/"],
        "api": "virtualnetworkssubnets",
    },
    ("BastionHost", "network.azure.com"): {
        "api_paths": ["apis/network.azure.com/v1api20220701/"],
        "api": "bastionhosts",
    },
    ("NatGateway", "network.azure.com"): {
        "api_paths": ["apis/network.azure.com/v1api20220701/"],
        "api": "natgateways",
    },
    ("PrivateEndpoint", "network.azure.com"): {
        "api_paths": ["apis/network.azure.com/v1api20220701/"],
        "api": "privateendpoints",
    },
    # network.deckhouse.io
    ("ClusterALBInstance", "network.deckhouse.io"): {
        "api_paths": ["apis/network.deckhouse.io/v1alpha1/"],
        "api": "clusteralbinstances",
        "namespaced": False,
    },
    ("CNIMigration", "network.deckhouse.io"): {
        "api_paths": ["apis/network.deckhouse.io/v1alpha1/"],
        "api": "cnimigrations",
        "namespaced": False,
    },
    ("CNINodeMigration", "network.deckhouse.io"): {
        "api_paths": ["apis/network.deckhouse.io/v1alpha1/"],
        "api": "cninodemigrations",
        "namespaced": False,
    },
    # networkaddonsoperator.network.kubevirt.io
    ("NetworkAddonsConfig", "networkaddonsoperator.network.kubevirt.io"): {
        "api_paths": ["apis/networkaddonsoperator.network.kubevirt.io/v1/"],
        "api": "networkaddonsconfigs",
        "namespaced": False,
    },
    # network.harvesterhci.io
    ("ClusterNetwork", "network.harvesterhci.io"): {
        "api_paths": ["apis/network.harvesterhci.io/v1beta1/"],
        "api": "clusternetworks",
        "namespaced": False,
    },
    ("HostNetworkConfig", "network.harvesterhci.io"): {
        "api_paths": ["apis/network.harvesterhci.io/v1beta1/"],
        "api": "hostnetworkconfigs",
        "namespaced": False,
    },
    ("LinkMonitor", "network.harvesterhci.io"): {
        "api_paths": ["apis/network.harvesterhci.io/v1beta1/"],
        "api": "linkmonitors",
        "namespaced": False,
    },
    ("VlanConfig", "network.harvesterhci.io"): {
        "api_paths": ["apis/network.harvesterhci.io/v1beta1/"],
        "api": "vlanconfigs",
        "namespaced": False,
    },
    ("VlanStatus", "network.harvesterhci.io"): {
        "api_paths": ["apis/network.harvesterhci.io/v1beta1/"],
        "api": "vlanstatuses",
        "namespaced": False,
    },
    # network.openshift.io
    ("ClusterNetwork", "network.openshift.io"): {
        "api_paths": ["apis/network.openshift.io/v1/"],
        "api": "clusternetworks",
        "namespaced": False,
    },
    ("DNSNameResolver", "network.openshift.io"): {
        "api_paths": ["apis/network.openshift.io/v1alpha1/"],
        "api": "dnsnameresolvers",
    },
    ("EgressNetworkPolicy", "network.openshift.io"): {
        "api_paths": ["apis/network.openshift.io/v1/"],
        "api": "egressnetworkpolicies",
    },
    ("HostSubnet", "network.openshift.io"): {
        "api_paths": ["apis/network.openshift.io/v1/"],
        "api": "hostsubnets",
        "namespaced": False,
    },
    ("NetNamespace", "network.openshift.io"): {
        "api_paths": ["apis/network.openshift.io/v1/"],
        "api": "netnamespaces",
        "namespaced": False,
    },
    # network.operator.openshift.io
    ("EgressRouter", "network.operator.openshift.io"): {
        "api_paths": ["apis/network.operator.openshift.io/v1/"],
        "api": "egressrouters",
    },
    ("OperatorPKI", "network.operator.openshift.io"): {
        "api_paths": ["apis/network.operator.openshift.io/v1/"],
        "api": "operatorpkis",
    },
    # networking.internal.knative.dev
    ("Certificate", "networking.internal.knative.dev"): {
        "api_paths": ["apis/networking.internal.knative.dev/v1alpha1/"],
        "api": "certificates",
    },
    ("ClusterDomainClaim", "networking.internal.knative.dev"): {
        "api_paths": ["apis/networking.internal.knative.dev/v1alpha1/"],
        "api": "clusterdomainclaims",
        "namespaced": False,
    },
    ("Ingress", "networking.internal.knative.dev"): {
        "api_paths": ["apis/networking.internal.knative.dev/v1alpha1/"],
        "api": "ingresses",
    },
    ("ServerlessService", "networking.internal.knative.dev"): {
        "api_paths": ["apis/networking.internal.knative.dev/v1alpha1/"],
        "api": "serverlessservices",
    },
    # networking.istio.io
    ("DestinationRule", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1/",
                      "apis/networking.istio.io/v1beta1/"],
        "api": "destinationrules",
    },
    ("EnvoyFilter", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1beta1/",
                      "apis/networking.istio.io/v1alpha3/"],
        "api": "envoyfilters",
    },
    ("Gateway", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1/",
                      "apis/networking.istio.io/v1beta1/"],
        "api": "gateways",
    },
    ("ProxyConfig", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1beta1/",
                      "apis/networking.istio.io/v1alpha3/"],
        "api": "proxyconfigs",
    },
    ("ServiceEntry", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1/",
                      "apis/networking.istio.io/v1beta1/"],
        "api": "serviceentries",
    },
    ("Sidecar", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1/",
                      "apis/networking.istio.io/v1beta1/"],
        "api": "sidecars",
    },
    ("VirtualService", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1/",
                      "apis/networking.istio.io/v1beta1/"],
        "api": "virtualservices",
    },
    ("WorkloadEntry", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1/",
                      "apis/networking.istio.io/v1beta1/"],
        "api": "workloadentries",
    },
    ("WorkloadGroup", "networking.istio.io"): {
        "api_paths": ["apis/networking.istio.io/v1/",
                      "apis/networking.istio.io/v1beta1/"],
        "api": "workloadgroups",
    },
    # neuvector.com
    ("NvAdmissionControlSecurityRule", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvadmissioncontrolsecurityrules",
        "namespaced": False,
    },
    ("NvClusterSecurityRule", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvclustersecurityrules",
        "namespaced": False,
    },
    ("NvComplianceProfile", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvcomplianceprofiles",
        "namespaced": False,
    },
    ("NvDlpSecurityRule", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvdlpsecurityrules",
        "namespaced": False,
    },
    ("NvGroupDefinition", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvgroupdefinitions",
    },
    ("NvResponseRuleSecurityRule", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvresponserulesecurityrules",
        "namespaced": False,
    },
    ("NvSecurityRule", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvsecurityrules",
    },
    ("NvVulnerabilityProfile", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvvulnerabilityprofiles",
        "namespaced": False,
    },
    ("NvWafSecurityRule", "neuvector.com"): {
        "api_paths": ["apis/neuvector.com/v1/"],
        "api": "nvwafsecurityrules",
        "namespaced": False,
    },
    # nfd.k8s-sigs.io
    ("NodeFeature", "nfd.k8s-sigs.io"): {
        "api_paths": ["apis/nfd.k8s-sigs.io/v1alpha1/"],
        "api": "nodefeatures",
    },
    ("NodeFeatureGroup", "nfd.k8s-sigs.io"): {
        "api_paths": ["apis/nfd.k8s-sigs.io/v1alpha1/"],
        "api": "nodefeaturegroups",
    },
    ("NodeFeatureRule", "nfd.k8s-sigs.io"): {
        "api_paths": ["apis/nfd.k8s-sigs.io/v1alpha1/"],
        "api": "nodefeaturerules",
    },
    # nfd.openshift.io
    ("NodeFeature", "nfd.openshift.io"): {
        "api_paths": ["apis/nfd.openshift.io/v1alpha1/"],
        "api": "nodefeatures",
    },
    ("NodeFeatureDiscovery", "nfd.openshift.io"): {
        "api_paths": ["apis/nfd.openshift.io/v1/"],
        "api": "nodefeaturediscoveries",
    },
    ("NodeFeatureRule", "nfd.openshift.io"): {
        "api_paths": ["apis/nfd.openshift.io/v1alpha1/"],
        "api": "nodefeaturerules",
    },
    # node.harvesterhci.io
    ("CloudInit", "node.harvesterhci.io"): {
        "api_paths": ["apis/node.harvesterhci.io/v1beta1/"],
        "api": "cloudinits",
        "namespaced": False,
    },
    ("Hugepage", "node.harvesterhci.io"): {
        "api_paths": ["apis/node.harvesterhci.io/v1beta1/"],
        "api": "hugepages",
        "namespaced": False,
    },
    ("Ksmtuned", "node.harvesterhci.io"): {
        "api_paths": ["apis/node.harvesterhci.io/v1beta1/"],
        "api": "ksmtuneds",
        "namespaced": False,
    },
    ("NodeConfig", "node.harvesterhci.io"): {
        "api_paths": ["apis/node.harvesterhci.io/v1beta1/"],
        "api": "nodeconfigs",
    },
    # nodeinfo.volcano.sh
    ("Numatopology", "nodeinfo.volcano.sh"): {
        "api_paths": ["apis/nodeinfo.volcano.sh/v1alpha1/"],
        "api": "numatopologies",
    },
    # notification.toolkit.fluxcd.io
    ("Receiver", "notification.toolkit.fluxcd.io"): {
        "api_paths": ["apis/notification.toolkit.fluxcd.io/v1/",
                      "apis/notification.toolkit.fluxcd.io/v1beta2/"],
        "api": "receivers",
    },
    ("Alert", "notification.toolkit.fluxcd.io"): {
        "api_paths": ["apis/notification.toolkit.fluxcd.io/v1beta3/",
                      "apis/notification.toolkit.fluxcd.io/v1beta2/"],
        "api": "alerts",
    },
    ("Provider", "notification.toolkit.fluxcd.io"): {
        "api_paths": ["apis/notification.toolkit.fluxcd.io/v1beta3/",
                      "apis/notification.toolkit.fluxcd.io/v1beta2/"],
        "api": "providers",
    },
    # nvidia.com
    ("ClusterPolicy", "nvidia.com"): {
        "api_paths": ["apis/nvidia.com/v1/"],
        "api": "clusterpolicies",
        "namespaced": False,
    },
    ("GPUCluster", "nvidia.com"): {
        "api_paths": ["apis/nvidia.com/v1alpha1/"],
        "api": "gpuclusters",
        "namespaced": False,
    },
    ("NVIDIADriver", "nvidia.com"): {
        "api_paths": ["apis/nvidia.com/v1alpha1/"],
        "api": "nvidiadrivers",
        "namespaced": False,
    },
    # oauth.openshift.io
    ("OAuthAccessToken", "oauth.openshift.io"): {
        "api_paths": ["apis/oauth.openshift.io/v1/"],
        "api": "oauthaccesstokens",
        "namespaced": False,
    },
    ("OAuthAuthorizeToken", "oauth.openshift.io"): {
        "api_paths": ["apis/oauth.openshift.io/v1/"],
        "api": "oauthauthorizetokens",
        "namespaced": False,
    },
    ("OAuthClientAuthorization", "oauth.openshift.io"): {
        "api_paths": ["apis/oauth.openshift.io/v1/"],
        "api": "oauthclientauthorizations",
        "namespaced": False,
    },
    ("OAuthClient", "oauth.openshift.io"): {
        "api_paths": ["apis/oauth.openshift.io/v1/"],
        "api": "oauthclients",
        "namespaced": False,
    },
    ("UserOAuthAccessToken", "oauth.openshift.io"): {
        "api_paths": ["apis/oauth.openshift.io/v1/"],
        "api": "useroauthaccesstokens",
        "namespaced": False,
    },
    # objectbucket.io
    ("ObjectBucketClaim", "objectbucket.io"): {
        "api_paths": ["apis/objectbucket.io/v1alpha1/"],
        "api": "objectbucketclaims",
    },
    ("ObjectBucket", "objectbucket.io"): {
        "api_paths": ["apis/objectbucket.io/v1alpha1/"],
        "api": "objectbuckets",
        "namespaced": False,
    },
    # observability.deckhouse.io
    ("ClusterLog", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterlogs",
        "namespaced": False,
    },
    ("ClusterMetric", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clustermetrics",
        "namespaced": False,
    },
    ("ClusterObservabilityAlertAdditionalLabels", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilityalertadditionallabels",
        "namespaced": False,
    },
    ("ClusterObservabilityDashboard", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitydashboards",
        "namespaced": False,
    },
    ("ClusterObservabilityLogsRulesGroup", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitylogsrulesgroups",
        "namespaced": False,
    },
    ("ClusterObservabilityMetricsRecordingRule", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitymetricsrecordingrules",
        "namespaced": False,
    },
    ("ClusterObservabilityMetricsRulesGroup", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitymetricsrulesgroups",
        "namespaced": False,
    },
    ("ClusterObservabilityNotificationChannel", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitynotificationchannels",
        "namespaced": False,
    },
    ("ClusterObservabilityNotificationPolicy", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitynotificationpolicies",
        "namespaced": False,
    },
    ("ClusterObservabilityNotificationSilence", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitynotificationsilences",
        "namespaced": False,
    },
    ("ClusterObservabilityPropagatedDashboard", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitypropagateddashboards",
        "namespaced": False,
    },
    ("ClusterObservabilityPropagatedMetricsRulesGroup", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitypropagatedmetricsrulesgroups",
        "namespaced": False,
    },
    ("ClusterObservabilityPropagatedNotificationChannel", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitypropagatednotificationchannels",
        "namespaced": False,
    },
    ("ClusterObservabilityPropagatedNotificationPolicy", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "clusterobservabilitypropagatednotificationpolicies",
        "namespaced": False,
    },
    ("ObservabilityDashboard", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitydashboards",
    },
    ("ObservabilityDatasource", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitydatasources",
    },
    ("ObservabilityLogsRulesGroup", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitylogsrulesgroups",
    },
    ("ObservabilityMetricsAlertingRuleOverride", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitymetricsalertingruleoverrides",
    },
    ("ObservabilityMetricsAlertingRule", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitymetricsalertingrules",
    },
    ("ObservabilityMetricsRecordingRule", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitymetricsrecordingrules",
    },
    ("ObservabilityMetricsRulesGroup", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitymetricsrulesgroups",
    },
    ("ObservabilityNotificationChannel", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitynotificationchannels",
    },
    ("ObservabilityNotificationPolicy", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitynotificationpolicies",
    },
    ("ObservabilityNotificationSilence", "observability.deckhouse.io"): {
        "api_paths": ["apis/observability.deckhouse.io/v1alpha1/"],
        "api": "observabilitynotificationsilences",
    },
    # observability.openshift.io
    ("ClusterLogForwarder", "observability.openshift.io"): {
        "api_paths": ["apis/observability.openshift.io/v1/"],
        "api": "clusterlogforwarders",
    },
    ("ObservabilityInstaller", "observability.openshift.io"): {
        "api_paths": ["apis/observability.openshift.io/v1alpha1/"],
        "api": "observabilityinstallers",
    },
    ("UIPlugin", "observability.openshift.io"): {
        "api_paths": ["apis/observability.openshift.io/v1alpha1/"],
        "api": "uiplugins",
        "namespaced": False,
    },
    # olm.operatorframework.io
    ("ClusterCatalog", "olm.operatorframework.io"): {
        "api_paths": ["apis/olm.operatorframework.io/v1/"],
        "api": "clustercatalogs",
        "namespaced": False,
    },
    ("ClusterExtension", "olm.operatorframework.io"): {
        "api_paths": ["apis/olm.operatorframework.io/v1/"],
        "api": "clusterextensions",
        "namespaced": False,
    },
    ("ClusterObjectSet", "olm.operatorframework.io"): {
        "api_paths": ["apis/olm.operatorframework.io/v1/"],
        "api": "clusterobjectsets",
        "namespaced": False,
    },
    # openstack.k-orc.cloud
    ("AddressScope", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "addressscopes",
    },
    ("ApplicationCredential", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "applicationcredentials",
    },
    ("Domain", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "domains",
    },
    ("Endpoint", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "endpoints",
    },
    ("Flavor", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "flavors",
    },
    ("FloatingIP", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "floatingips",
    },
    ("Group", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "groups",
    },
    ("Image", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "images",
    },
    ("KeyPair", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "keypairs",
    },
    ("Network", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "networks",
    },
    ("Port", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "ports",
    },
    ("Project", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "projects",
    },
    ("Role", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "roles",
    },
    ("RouterInterface", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "routerinterfaces",
    },
    ("Router", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "routers",
    },
    ("SecurityGroup", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "securitygroups",
    },
    ("Server", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "servers",
    },
    ("ServerGroup", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "servergroups",
    },
    ("Service", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "services",
    },
    ("Subnet", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "subnets",
    },
    ("Trunk", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "trunks",
    },
    ("User", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "users",
    },
    ("Volume", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "volumes",
    },
    ("VolumeType", "openstack.k-orc.cloud"): {
        "api_paths": ["apis/openstack.k-orc.cloud/v1alpha1/"],
        "api": "volumetypes",
    },
    # opentelemetry.io
    ("Instrumentation", "opentelemetry.io"): {
        "api_paths": ["apis/opentelemetry.io/v1alpha1/"],
        "api": "instrumentations",
    },
    ("OpAMPBridge", "opentelemetry.io"): {
        "api_paths": ["apis/opentelemetry.io/v1alpha1/"],
        "api": "opampbridges",
    },
    ("OpenTelemetryCollector", "opentelemetry.io"): {
        "api_paths": ["apis/opentelemetry.io/v1beta1/",
                      "apis/opentelemetry.io/v1alpha1/"],
        "api": "opentelemetrycollectors",
    },
    ("TargetAllocator", "opentelemetry.io"): {
        "api_paths": ["apis/opentelemetry.io/v1alpha1/"],
        "api": "targetallocators",
    },
    # operations.kubeedge.io
    ("ImagePrePullJob", "operations.kubeedge.io"): {
        "api_paths": ["apis/operations.kubeedge.io/v1alpha1/"],
        "api": "imageprepulljobs",
        "namespaced": False,
    },
    ("NodeUpgradeJob", "operations.kubeedge.io"): {
        "api_paths": ["apis/operations.kubeedge.io/v1alpha1/"],
        "api": "nodeupgradejobs",
        "namespaced": False,
    },
    # operator.openshift.io
    ("Authentication", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "authentications",
        "namespaced": False,
    },
    ("CloudCredential", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "cloudcredentials",
        "namespaced": False,
    },
    ("ClusterAPI", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1alpha1/"],
        "api": "clusterapis",
        "namespaced": False,
    },
    ("ClusterCSIDriver", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "clustercsidrivers",
        "namespaced": False,
    },
    ("ClusterVersionOperator", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1alpha1/"],
        "api": "clusterversionoperators",
        "namespaced": False,
    },
    ("Config", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "configs",
        "namespaced": False,
    },
    ("Console", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "consoles",
        "namespaced": False,
    },
    ("CSISnapshotController", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "csisnapshotcontrollers",
        "namespaced": False,
    },
    ("DNS", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "dnses",
        "namespaced": False,
    },
    ("Etcd", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "etcds",
        "namespaced": False,
    },
    ("EtcdBackup", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1alpha1/"],
        "api": "etcdbackups",
        "namespaced": False,
    },
    ("ImageContentSourcePolicy", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1alpha1/"],
        "api": "imagecontentsourcepolicies",
        "namespaced": False,
    },
    ("Ingress", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1alpha1/"],
        "api": "ingresses",
        "namespaced": False,
    },
    ("IngressController", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "ingresscontrollers",
    },
    ("InsightsOperator", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "insightsoperators",
        "namespaced": False,
    },
    ("KubeAPIServer", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "kubeapiservers",
        "namespaced": False,
    },
    ("KubeControllerManager", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "kubecontrollermanagers",
        "namespaced": False,
    },
    ("KubeScheduler", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "kubeschedulers",
        "namespaced": False,
    },
    ("KubeStorageVersionMigrator", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "kubestorageversionmigrators",
        "namespaced": False,
    },
    ("MachineConfiguration", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "machineconfigurations",
        "namespaced": False,
    },
    ("Network", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "networks",
        "namespaced": False,
    },
    ("OLM", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/",
                      "apis/operator.openshift.io/v1alpha1/"],
        "api": "olms",
        "namespaced": False,
    },
    ("OpenShiftAPIServer", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "openshiftapiservers",
        "namespaced": False,
    },
    ("OpenShiftControllerManager", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "openshiftcontrollermanagers",
        "namespaced": False,
    },
    ("ServiceCA", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "servicecas",
        "namespaced": False,
    },
    ("Storage", "operator.openshift.io"): {
        "api_paths": ["apis/operator.openshift.io/v1/"],
        "api": "storages",
        "namespaced": False,
    },
    # operator.knative.dev
    ("KnativeEventing", "operator.knative.dev"): {
        "api_paths": ["apis/operator.knative.dev/v1beta1/"],
        "api": "knativeeventings",
    },
    ("KnativeServing", "operator.knative.dev"): {
        "api_paths": ["apis/operator.knative.dev/v1beta1/"],
        "api": "knativeservings",
    },
    # operator.tigera.io
    ("APIServer", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "apiservers",
        "namespaced": False,
    },
    ("GatewayAPI", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "gatewayapis",
        "namespaced": False,
    },
    ("Goldmane", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "goldmanes",
        "namespaced": False,
    },
    ("ImageSet", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "imagesets",
        "namespaced": False,
    },
    ("Installation", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "installations",
        "namespaced": False,
    },
    ("ManagementClusterConnection", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "managementclusterconnections",
        "namespaced": False,
    },
    ("TigeraStatus", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "tigerastatuses",
        "namespaced": False,
    },
    ("Whisker", "operator.tigera.io"): {
        "api_paths": ["apis/operator.tigera.io/v1/"],
        "api": "whiskers",
        "namespaced": False,
    },
    # operator.tekton.dev
    ("ManualApprovalGate", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "manualapprovalgates",
        "namespaced": False,
    },
    ("OpenShiftPipelinesAsCode", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "openshiftpipelinesascodes",
        "namespaced": False,
    },
    ("SyncerService", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "syncerservices",
        "namespaced": False,
    },
    ("TektonAddon", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonaddons",
        "namespaced": False,
    },
    ("TektonChain", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonchains",
        "namespaced": False,
    },
    ("TektonConfig", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonconfigs",
        "namespaced": False,
    },
    ("TektonDashboard", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektondashboards",
        "namespaced": False,
    },
    ("TektonInstallerSet", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektoninstallersets",
        "namespaced": False,
    },
    ("TektonMulticlusterProxyAAE", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonmulticlusterproxyaaes",
        "namespaced": False,
    },
    ("TektonPipeline", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonpipelines",
        "namespaced": False,
    },
    ("TektonPruner", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonpruners",
        "namespaced": False,
    },
    ("TektonResult", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonresults",
        "namespaced": False,
    },
    ("TektonScheduler", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektonschedulers",
        "namespaced": False,
    },
    ("TektonTrigger", "operator.tekton.dev"): {
        "api_paths": ["apis/operator.tekton.dev/v1alpha1/"],
        "api": "tektontriggers",
        "namespaced": False,
    },
    # operators.coreos.com
    ("CatalogSource", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v1alpha1/"],
        "api": "catalogsources",
    },
    ("ClusterServiceVersion", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v1alpha1/"],
        "api": "clusterserviceversions",
    },
    ("InstallPlan", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v1alpha1/"],
        "api": "installplans",
    },
    ("OLMConfig", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v1/"],
        "api": "olmconfigs",
        "namespaced": False,
    },
    ("OperatorCondition", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v2/"],
        "api": "operatorconditions",
    },
    ("OperatorGroup", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v1/"],
        "api": "operatorgroups",
    },
    ("Operator", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v1/"],
        "api": "operators",
        "namespaced": False,
    },
    ("Subscription", "operators.coreos.com"): {
        "api_paths": ["apis/operators.coreos.com/v1alpha1/"],
        "api": "subscriptions",
    },
    # operators.operatorframework.io
    ("Operator", "operators.operatorframework.io"): {
        "api_paths": ["apis/operators.operatorframework.io/v1alpha1/"],
        "api": "operators",
        "namespaced": False,
    },
    # packageregistry.k8s.elastic.co
    ("PackageRegistry", "packageregistry.k8s.elastic.co"): {
        "api_paths": ["apis/packageregistry.k8s.elastic.co/v1alpha1/"],
        "api": "packageregistries",
    },
    # packages.operators.coreos.com
    ("PackageManifest", "packages.operators.coreos.com"): {
        "api_paths": ["apis/packages.operators.coreos.com/v1/"],
        "api": "packagemanifests",
    },
    # paperclip.inc
    ("Instance", "paperclip.inc"): {
        "api_paths": ["apis/paperclip.inc/v1alpha1/"],
        "api": "instances",
    },
    ("PaperclipClusterDefaults", "paperclip.inc"): {
        "api_paths": ["apis/paperclip.inc/v1alpha1/"],
        "api": "paperclipclusterdefaults",
        "namespaced": False,
    },
    ("PaperclipSelfConfig", "paperclip.inc"): {
        "api_paths": ["apis/paperclip.inc/v1alpha1/"],
        "api": "paperclipselfconfigs",
    },
    # performance.openshift.io
    ("PerformanceProfile", "performance.openshift.io"): {
        "api_paths": ["apis/performance.openshift.io/v2/"],
        "api": "performanceprofiles",
        "namespaced": False,
    },
    # perses.dev
    ("Perses", "perses.dev"): {
        "api_paths": ["apis/perses.dev/v1alpha2/",
                      "apis/perses.dev/v1alpha1/"],
        "api": "perses",
    },
    ("PersesDashboard", "perses.dev"): {
        "api_paths": ["apis/perses.dev/v1alpha2/",
                      "apis/perses.dev/v1alpha1/"],
        "api": "persesdashboards",
    },
    ("PersesDatasource", "perses.dev"): {
        "api_paths": ["apis/perses.dev/v1alpha2/",
                      "apis/perses.dev/v1alpha1/"],
        "api": "persesdatasources",
    },
    ("PersesGlobalDatasource", "perses.dev"): {
        "api_paths": ["apis/perses.dev/v1alpha2/"],
        "api": "persesglobaldatasources",
        "namespaced": False,
    },
    # plan.cattle.io
    ("Beacon", "plan.cattle.io"): {
        "api_paths": ["apis/plan.cattle.io/v1alpha1/"],
        "api": "beacons",
    },
    # platform.openshift.io
    ("PlatformOperator", "platform.openshift.io"): {
        "api_paths": ["apis/platform.openshift.io/v1alpha1/"],
        "api": "platformoperators",
        "namespaced": False,
    },
    # plugin.kubevirt.io
    ("Plugin", "plugin.kubevirt.io"): {
        "api_paths": ["apis/plugin.kubevirt.io/v1alpha1/"],
        "api": "plugins",
        "namespaced": False,
    },
    # policies.kyverno.io
    ("DeletingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "deletingpolicies",
        "namespaced": False,
    },
    ("GeneratingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "generatingpolicies",
        "namespaced": False,
    },
    ("ImageValidatingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "imagevalidatingpolicies",
        "namespaced": False,
    },
    ("MutatingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "mutatingpolicies",
        "namespaced": False,
    },
    ("NamespacedDeletingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "namespaceddeletingpolicies",
    },
    ("NamespacedGeneratingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "namespacedgeneratingpolicies",
    },
    ("NamespacedImageValidatingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "namespacedimagevalidatingpolicies",
    },
    ("NamespacedMutatingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "namespacedmutatingpolicies",
    },
    ("NamespacedValidatingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "namespacedvalidatingpolicies",
    },
    ("PolicyException", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "policyexceptions",
    },
    ("ValidatingPolicy", "policies.kyverno.io"): {
        "api_paths": ["apis/policies.kyverno.io/v1/"],
        "api": "validatingpolicies",
        "namespaced": False,
    },
    # policy.cert-manager.io
    ("CertificateRequestPolicy", "policy.cert-manager.io"): {
        "api_paths": ["apis/policy.cert-manager.io/v1alpha1/"],
        "api": "certificaterequestpolicies",
        "namespaced": False,
    },
    # policy.kruise.io
    ("PodUnavailableBudget", "policy.kruise.io"): {
        "api_paths": ["apis/policy.kruise.io/v1alpha1/"],
        "api": "podunavailablebudgets",
    },
    # policy.kubeedge.io
    ("ServiceAccountAccess", "policy.kubeedge.io"): {
        "api_paths": ["apis/policy.kubeedge.io/v1alpha1/"],
        "api": "serviceaccountaccesses",
    },
    # policy.linkerd.io
    ("AuthorizationPolicy", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1alpha1/"],
        "api": "authorizationpolicies",
    },
    ("EgressNetwork", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1alpha1/"],
        "api": "egressnetworks",
    },
    ("HTTPLocalRateLimitPolicy", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1alpha1/"],
        "api": "httplocalratelimitpolicies",
    },
    ("HTTPRoute", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1beta3/"],
        "api": "httproutes",
    },
    ("MeshTLSAuthentication", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1alpha1/"],
        "api": "meshtlsauthentications",
    },
    ("NetworkAuthentication", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1alpha1/"],
        "api": "networkauthentications",
    },
    ("ServerAuthorization", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1beta1/"],
        "api": "serverauthorizations",
    },
    ("Server", "policy.linkerd.io"): {
        "api_paths": ["apis/policy.linkerd.io/v1beta3/"],
        "api": "servers",
    },
    # pool.kubevirt.io
    ("VirtualMachinePool", "pool.kubevirt.io"): {
        "api_paths": ["apis/pool.kubevirt.io/v1beta1/",
                      "apis/pool.kubevirt.io/v1alpha1/"],
        "api": "virtualmachinepools",
    },
    # populator.storage.k8s.io
    ("VolumePopulator", "populator.storage.k8s.io"): {
        "api_paths": ["apis/populator.storage.k8s.io/v1beta1/"],
        "api": "volumepopulators",
        "namespaced": False,
    },
    # postgresql.cnpg.io
    ("Backup", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "backups",
    },
    ("ClusterImageCatalog", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "clusterimagecatalogs",
        "namespaced": False,
    },
    ("Cluster", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "clusters",
    },
    ("Database", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "databases",
    },
    ("DatabaseRole", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "databaseroles",
    },
    ("FailoverQuorum", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "failoverquorums",
    },
    ("ImageCatalog", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "imagecatalogs",
    },
    ("Pooler", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "poolers",
    },
    ("Publication", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "publications",
    },
    ("ScheduledBackup", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "scheduledbackups",
    },
    ("Subscription", "postgresql.cnpg.io"): {
        "api_paths": ["apis/postgresql.cnpg.io/v1/"],
        "api": "subscriptions",
    },
    # pmem-csi.intel.com
    ("PmemCSIDeployment", "pmem-csi.intel.com"): {
        "api_paths": ["apis/pmem-csi.intel.com/v1beta1/"],
        "api": "pmemcsideployments",
    },
    # projectcalico.org
    ("Profile", "projectcalico.org"): {
        "api_paths": ["apis/projectcalico.org/v3/"],
        "api": "profiles",
        "namespaced": False,
    },
    # projectcontour.io
    ("HTTPProxy", "projectcontour.io"): {
        "api_paths": ["apis/projectcontour.io/v1/"],
        "api": "httpproxies",
    },
    ("TLSCertificateDelegation", "projectcontour.io"): {
        "api_paths": ["apis/projectcontour.io/v1/"],
        "api": "tlscertificatedelegations",
    },
    ("ContourConfiguration", "projectcontour.io"): {
        "api_paths": ["apis/projectcontour.io/v1alpha1/"],
        "api": "contourconfigurations",
    },
    ("ContourDeployment", "projectcontour.io"): {
        "api_paths": ["apis/projectcontour.io/v1alpha1/"],
        "api": "contourdeployments",
    },
    ("ExtensionService", "projectcontour.io"): {
        "api_paths": ["apis/projectcontour.io/v1alpha1/"],
        "api": "extensionservices",
    },
    # project.cattle.io
    ("AppRevision", "project.cattle.io"): {
        "api_paths": ["apis/project.cattle.io/v3/"],
        "api": "apprevisions",
    },
    ("App", "project.cattle.io"): {
        "api_paths": ["apis/project.cattle.io/v3/"],
        "api": "apps",
    },
    # project.openshift.io
    ("ProjectRequest", "project.openshift.io"): {
        "api_paths": ["apis/project.openshift.io/v1/"],
        "api": "projectrequests",
        "namespaced": False,
    },
    ("Project", "project.openshift.io"): {
        "api_paths": ["apis/project.openshift.io/v1/"],
        "api": "projects",
        "namespaced": False,
    },
    # provisioning.cattle.io
    ("Cluster", "provisioning.cattle.io"): {
        "api_paths": ["apis/provisioning.cattle.io/v1/"],
        "api": "clusters",
    },
    # quota.koordinator.sh
    ("ElasticQuotaProfile", "quota.koordinator.sh"): {
        "api_paths": ["apis/quota.koordinator.sh/v1alpha1/"],
        "api": "elasticquotaprofiles",
    },
    # quota.openshift.io
    ("AppliedClusterResourceQuota", "quota.openshift.io"): {
        "api_paths": ["apis/quota.openshift.io/v1/"],
        "api": "appliedclusterresourcequotas",
    },
    ("ClusterResourceQuota", "quota.openshift.io"): {
        "api_paths": ["apis/quota.openshift.io/v1/"],
        "api": "clusterresourcequotas",
        "namespaced": False,
    },
    # ray.io
    ("RayCluster", "ray.io"): {
        "api_paths": ["apis/ray.io/v1/",
                      "apis/ray.io/v1alpha1/"],
        "api": "rayclusters",
    },
    ("RayCronJob", "ray.io"): {
        "api_paths": ["apis/ray.io/v1/"],
        "api": "raycronjobs",
    },
    ("RayJob", "ray.io"): {
        "api_paths": ["apis/ray.io/v1/",
                      "apis/ray.io/v1alpha1/"],
        "api": "rayjobs",
    },
    ("RayService", "ray.io"): {
        "api_paths": ["apis/ray.io/v1/",
                      "apis/ray.io/v1alpha1/"],
        "api": "rayservices",
    },
    # rbacmanager.reactiveops.io
    ("RBACDefinition", "rbacmanager.reactiveops.io"): {
        "api_paths": ["apis/rbacmanager.reactiveops.io/v1beta1/"],
        "api": "rbacdefinitions",
        "namespaced": False,
    },
    # reaper.cassandra-reaper.io
    ("Reaper", "reaper.cassandra-reaper.io"): {
        "api_paths": ["apis/reaper.cassandra-reaper.io/v1alpha1/"],
        "api": "reapers",
    },
    # reliablesyncs.kubeedge.io
    ("ClusterObjectSync", "reliablesyncs.kubeedge.io"): {
        "api_paths": ["apis/reliablesyncs.kubeedge.io/v1alpha1/"],
        "api": "clusterobjectsyncs",
        "namespaced": False,
    },
    ("ObjectSync", "reliablesyncs.kubeedge.io"): {
        "api_paths": ["apis/reliablesyncs.kubeedge.io/v1alpha1/"],
        "api": "objectsyncs",
    },
    # remediation.medik8s.io
    ("NodeHealthCheck", "remediation.medik8s.io"): {
        "api_paths": ["apis/remediation.medik8s.io/v1alpha1/"],
        "api": "nodehealthchecks",
        "namespaced": False,
    },
    # reporting.kio.kasten.io
    ("Report", "reporting.kio.kasten.io"): {
        "api_paths": ["apis/reporting.kio.kasten.io/v1alpha1/"],
        "api": "reports",
    },
    # reports.kyverno.io
    ("ClusterEphemeralReport", "reports.kyverno.io"): {
        "api_paths": ["apis/reports.kyverno.io/v1/"],
        "api": "clusterephemeralreports",
        "namespaced": False,
    },
    ("EphemeralReport", "reports.kyverno.io"): {
        "api_paths": ["apis/reports.kyverno.io/v1/"],
        "api": "ephemeralreports",
    },
    # resource.nvidia.com
    ("ComputeDomainClique", "resource.nvidia.com"): {
        "api_paths": ["apis/resource.nvidia.com/v1beta1/"],
        "api": "computedomaincliques",
    },
    ("ComputeDomain", "resource.nvidia.com"): {
        "api_paths": ["apis/resource.nvidia.com/v1beta1/"],
        "api": "computedomains",
    },
    # resolution.tekton.dev
    ("ResolutionRequest", "resolution.tekton.dev"): {
        "api_paths": ["apis/resolution.tekton.dev/v1beta1/"],
        "api": "resolutionrequests",
    },
    # resources.azure.com
    ("ResourceGroup", "resources.azure.com"): {
        "api_paths": ["apis/resources.azure.com/v1api20200601/"],
        "api": "resourcegroups",
    },
    # rke-machine-config.cattle.io
    ("Amazonec2Config", "rke-machine-config.cattle.io"): {
        "api_paths": ["apis/rke-machine-config.cattle.io/v1/"],
        "api": "amazonec2configs",
    },
    ("AzureConfig", "rke-machine-config.cattle.io"): {
        "api_paths": ["apis/rke-machine-config.cattle.io/v1/"],
        "api": "azureconfigs",
    },
    ("DigitaloceanConfig", "rke-machine-config.cattle.io"): {
        "api_paths": ["apis/rke-machine-config.cattle.io/v1/"],
        "api": "digitaloceanconfigs",
    },
    ("HarvesterConfig", "rke-machine-config.cattle.io"): {
        "api_paths": ["apis/rke-machine-config.cattle.io/v1/"],
        "api": "harvesterconfigs",
    },
    ("LinodeConfig", "rke-machine-config.cattle.io"): {
        "api_paths": ["apis/rke-machine-config.cattle.io/v1/"],
        "api": "linodeconfigs",
    },
    ("VmwarevsphereConfig", "rke-machine-config.cattle.io"): {
        "api_paths": ["apis/rke-machine-config.cattle.io/v1/"],
        "api": "vmwarevsphereconfigs",
    },
    # rke-machine.cattle.io
    ("Amazonec2Machine", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "amazonec2machines",
    },
    ("Amazonec2MachineTemplate", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "amazonec2machinetemplates",
    },
    ("AzureMachine", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "azuremachines",
    },
    ("AzureMachineTemplate", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "azuremachinetemplates",
    },
    ("DigitaloceanMachine", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "digitaloceanmachines",
    },
    ("DigitaloceanMachineTemplate", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "digitaloceanmachinetemplates",
    },
    ("HarvesterMachine", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "harvestermachines",
    },
    ("HarvesterMachineTemplate", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "harvestermachinetemplates",
    },
    ("LinodeMachine", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "linodemachines",
    },
    ("LinodeMachineTemplate", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "linodemachinetemplates",
    },
    ("VmwarevsphereMachine", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "vmwarevspheremachines",
    },
    ("VmwarevsphereMachineTemplate", "rke-machine.cattle.io"): {
        "api_paths": ["apis/rke-machine.cattle.io/v1/"],
        "api": "vmwarevspheremachinetemplates",
    },
    # rke.cattle.io
    ("CustomMachine", "rke.cattle.io"): {
        "api_paths": ["apis/rke.cattle.io/v1/"],
        "api": "custommachines",
    },
    ("ETCDSnapshot", "rke.cattle.io"): {
        "api_paths": ["apis/rke.cattle.io/v1/"],
        "api": "etcdsnapshots",
    },
    ("RKEBootstrap", "rke.cattle.io"): {
        "api_paths": ["apis/rke.cattle.io/v1/"],
        "api": "rkebootstraps",
    },
    ("RKEBootstrapTemplate", "rke.cattle.io"): {
        "api_paths": ["apis/rke.cattle.io/v1/"],
        "api": "rkebootstraptemplates",
    },
    ("RKECluster", "rke.cattle.io"): {
        "api_paths": ["apis/rke.cattle.io/v1/"],
        "api": "rkeclusters",
    },
    ("RKEControlPlane", "rke.cattle.io"): {
        "api_paths": ["apis/rke.cattle.io/v1/"],
        "api": "rkecontrolplanes",
    },
    # rollouts.kruise.io
    ("RolloutHistory", "rollouts.kruise.io"): {
        "api_paths": ["apis/rollouts.kruise.io/v1alpha1/"],
        "api": "rollouthistories",
    },
    ("TrafficRouting", "rollouts.kruise.io"): {
        "api_paths": ["apis/rollouts.kruise.io/v1alpha1/"],
        "api": "trafficroutings",
    },
    ("BatchRelease", "rollouts.kruise.io"): {
        "api_paths": ["apis/rollouts.kruise.io/v1beta1/"],
        "api": "batchreleases",
    },
    ("Rollout", "rollouts.kruise.io"): {
        "api_paths": ["apis/rollouts.kruise.io/v1beta1/"],
        "api": "rollouts",
    },
    # route.openshift.io
    ("Route", "route.openshift.io"): {
        "api_paths": ["apis/route.openshift.io/v1/"],
        "api": "routes",
    },
    # rules.kubeedge.io
    ("RuleEndpoint", "rules.kubeedge.io"): {
        "api_paths": ["apis/rules.kubeedge.io/v1/"],
        "api": "ruleendpoints",
    },
    ("Rule", "rules.kubeedge.io"): {
        "api_paths": ["apis/rules.kubeedge.io/v1/"],
        "api": "rules",
    },
    # samples.operator.openshift.io
    ("Config", "samples.operator.openshift.io"): {
        "api_paths": ["apis/samples.operator.openshift.io/v1/"],
        "api": "configs",
    },
    # scheduler.grove.io
    ("PodGang", "scheduler.grove.io"): {
        "api_paths": ["apis/scheduler.grove.io/v1alpha1/"],
        "api": "podgangs",
    },
    # scheduling.koordinator.sh
    ("Device", "scheduling.koordinator.sh"): {
        "api_paths": ["apis/scheduling.koordinator.sh/v1alpha1/"],
        "api": "devices",
        "namespaced": False,
    },
    ("PodMigrationJob", "scheduling.koordinator.sh"): {
        "api_paths": ["apis/scheduling.koordinator.sh/v1alpha1/"],
        "api": "podmigrationjobs",
        "namespaced": False,
    },
    ("Reservation", "scheduling.koordinator.sh"): {
        "api_paths": ["apis/scheduling.koordinator.sh/v1alpha1/"],
        "api": "reservations",
        "namespaced": False,
    },
    # scheduling.run.ai
    ("BindRequest", "scheduling.run.ai"): {
        "api_paths": ["apis/scheduling.run.ai/v1alpha2/"],
        "api": "bindrequests",
    },
    ("Queue", "scheduling.run.ai"): {
        "api_paths": ["apis/scheduling.run.ai/v2/"],
        "api": "queues",
        "namespaced": False,
    },
    ("PodGroup", "scheduling.run.ai"): {
        "api_paths": ["apis/scheduling.run.ai/v2alpha2/"],
        "api": "podgroups",
    },
    # scheduling.volcano.sh
    ("PodGroup", "scheduling.volcano.sh"): {
        "api_paths": ["apis/scheduling.volcano.sh/v1beta1/"],
        "api": "podgroups",
    },
    ("Queue", "scheduling.volcano.sh"): {
        "api_paths": ["apis/scheduling.volcano.sh/v1beta1/"],
        "api": "queues",
        "namespaced": False,
    },
    # security.istio.io
    ("AuthorizationPolicy", "security.istio.io"): {
        "api_paths": ["apis/security.istio.io/v1/",
                      "apis/security.istio.io/v1beta1/"],
        "api": "authorizationpolicies",
    },
    ("PeerAuthentication", "security.istio.io"): {
        "api_paths": ["apis/security.istio.io/v1/",
                      "apis/security.istio.io/v1beta1/"],
        "api": "peerauthentications",
    },
    ("RequestAuthentication", "security.istio.io"): {
        "api_paths": ["apis/security.istio.io/v1/",
                      "apis/security.istio.io/v1beta1/"],
        "api": "requestauthentications",
    },
    # security.internal.openshift.io
    ("RangeAllocation", "security.internal.openshift.io"): {
        "api_paths": ["apis/security.internal.openshift.io/v1/"],
        "api": "rangeallocations",
        "namespaced": False,
    },
    # security.openshift.io
    ("RangeAllocation", "security.openshift.io"): {
        "api_paths": ["apis/security.openshift.io/v1/"],
        "api": "rangeallocations",
        "namespaced": False,
    },
    ("SecurityContextConstraints", "security.openshift.io"): {
        "api_paths": ["apis/security.openshift.io/v1/"],
        "api": "securitycontextconstraints",
        "namespaced": False,
    },
    # servicecertsigner.config.openshift.io
    ("ServiceCertSignerOperatorConfig", "servicecertsigner.config.openshift.io"): {
        "api_paths": ["apis/servicecertsigner.config.openshift.io/v1alpha1/"],
        "api": "servicecertsigneroperatorconfigs",
        "namespaced": False,
    },
    # services.platform.opendatahub.io
    ("Auth", "services.platform.opendatahub.io"): {
        "api_paths": ["apis/services.platform.opendatahub.io/v1alpha1/"],
        "api": "auths",
        "namespaced": False,
    },
    ("Monitoring", "services.platform.opendatahub.io"): {
        "api_paths": ["apis/services.platform.opendatahub.io/v1alpha1/"],
        "api": "monitorings",
        "namespaced": False,
    },
    ("ServiceMesh", "services.platform.opendatahub.io"): {
        "api_paths": ["apis/services.platform.opendatahub.io/v1alpha1/"],
        "api": "servicemeshes",
        "namespaced": False,
    },
    # serving.knative.dev
    ("Configuration", "serving.knative.dev"): {
        "api_paths": ["apis/serving.knative.dev/v1/",
                      "apis/serving.knative.dev/v1beta1/"],
        "api": "configurations",
    },
    ("DomainMapping", "serving.knative.dev"): {
        "api_paths": ["apis/serving.knative.dev/v1beta1/",
                      "apis/serving.knative.dev/v1alpha1/"],
        "api": "domainmappings",
    },
    ("Revision", "serving.knative.dev"): {
        "api_paths": ["apis/serving.knative.dev/v1/",
                      "apis/serving.knative.dev/v1beta1/"],
        "api": "revisions",
    },
    ("Route", "serving.knative.dev"): {
        "api_paths": ["apis/serving.knative.dev/v1/",
                      "apis/serving.knative.dev/v1beta1/"],
        "api": "routes",
    },
    ("Service", "serving.knative.dev"): {
        "api_paths": ["apis/serving.knative.dev/v1/",
                      "apis/serving.knative.dev/v1beta1/"],
        "api": "services",
    },
    # serving.kserve.io
    ("ClusterLocalModel", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "clusterlocalmodels",
        "namespaced": False,
    },
    ("ClusterServingRuntime", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "clusterservingruntimes",
        "namespaced": False,
    },
    ("ClusterStorageContainer", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "clusterstoragecontainers",
        "namespaced": False,
    },
    ("InferenceGraph", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "inferencegraphs",
    },
    ("InferenceService", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1beta1/"],
        "api": "inferenceservices",
    },
    ("KernelCacheCapture", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "kernelcachecaptures",
    },
    ("KernelCacheNodeGroup", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "kernelcachenodegroups",
        "namespaced": False,
    },
    ("KernelCacheNode", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "kernelcachenodes",
        "namespaced": False,
    },
    ("KernelCache", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "kernelcaches",
    },
    ("LLMInferenceServiceConfig", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha2/"],
        "api": "llminferenceserviceconfigs",
    },
    ("LLMInferenceService", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha2/"],
        "api": "llminferenceservices",
    },
    ("LocalModelCache", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "localmodelcaches",
        "namespaced": False,
    },
    ("LocalModelNamespaceCache", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "localmodelnamespacecaches",
    },
    ("LocalModelNode", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "localmodelnodes",
        "namespaced": False,
    },
    ("LocalModelNodeGroup", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "localmodelnodegroups",
        "namespaced": False,
    },
    ("ServingRuntime", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "servingruntimes",
    },
    ("TrainedModel", "serving.kserve.io"): {
        "api_paths": ["apis/serving.kserve.io/v1alpha1/"],
        "api": "trainedmodels",
    },
    # serving.kubeflow.org
    ("InferenceService", "serving.kubeflow.org"): {
        "api_paths": ["apis/serving.kubeflow.org/v1alpha2/",
                      "apis/serving.kubeflow.org/v1beta1/"],
        "api": "inferenceservices",
    },
    ("TrainedModel", "serving.kubeflow.org"): {
        "api_paths": ["apis/serving.kubeflow.org/v1alpha2/"],
        "api": "trainedmodels",
    },
    # shard.volcano.sh
    ("NodeShard", "shard.volcano.sh"): {
        "api_paths": ["apis/shard.volcano.sh/v1alpha1/"],
        "api": "nodeshards",
        "namespaced": False,
    },
    # sharedresource.openshift.io
    ("SharedConfigMap", "sharedresource.openshift.io"): {
        "api_paths": ["apis/sharedresource.openshift.io/v1alpha1/"],
        "api": "sharedconfigmaps",
        "namespaced": False,
    },
    ("SharedSecret", "sharedresource.openshift.io"): {
        "api_paths": ["apis/sharedresource.openshift.io/v1alpha1/"],
        "api": "sharedsecrets",
        "namespaced": False,
    },
    # sinks.knative.dev
    ("IntegrationSink", "sinks.knative.dev"): {
        "api_paths": ["apis/sinks.knative.dev/v1alpha1/"],
        "api": "integrationsinks",
    },
    ("JobSink", "sinks.knative.dev"): {
        "api_paths": ["apis/sinks.knative.dev/v1alpha1/"],
        "api": "jobsinks",
    },
    # slo.koordinator.sh
    ("NodeMetric", "slo.koordinator.sh"): {
        "api_paths": ["apis/slo.koordinator.sh/v1alpha1/"],
        "api": "nodemetrics",
        "namespaced": False,
    },
    ("NodeSLO", "slo.koordinator.sh"): {
        "api_paths": ["apis/slo.koordinator.sh/v1alpha1/"],
        "api": "nodeslos",
        "namespaced": False,
    },
    # snapshot.kubevirt.io
    ("VirtualMachineRestore", "snapshot.kubevirt.io"): {
        "api_paths": ["apis/snapshot.kubevirt.io/v1beta1/",
                      "apis/snapshot.kubevirt.io/v1alpha1/"],
        "api": "virtualmachinerestores",
    },
    ("VirtualMachineSnapshotContent", "snapshot.kubevirt.io"): {
        "api_paths": ["apis/snapshot.kubevirt.io/v1beta1/",
                      "apis/snapshot.kubevirt.io/v1alpha1/"],
        "api": "virtualmachinesnapshotcontents",
    },
    ("VirtualMachineSnapshot", "snapshot.kubevirt.io"): {
        "api_paths": ["apis/snapshot.kubevirt.io/v1beta1/",
                      "apis/snapshot.kubevirt.io/v1alpha1/"],
        "api": "virtualmachinesnapshots",
    },
    # source.internal.operator-helm.deckhouse.io
    ("InternalNelmOperatorBucket", "source.internal.operator-helm.deckhouse.io"): {
        "api_paths": ["apis/source.internal.operator-helm.deckhouse.io/v1/"],
        "api": "internalnelmoperatorbuckets",
    },
    ("InternalNelmOperatorExternalArtifact", "source.internal.operator-helm.deckhouse.io"): {
        "api_paths": ["apis/source.internal.operator-helm.deckhouse.io/v1/"],
        "api": "internalnelmoperatorexternalartifacts",
    },
    ("InternalNelmOperatorGitRepository", "source.internal.operator-helm.deckhouse.io"): {
        "api_paths": ["apis/source.internal.operator-helm.deckhouse.io/v1/"],
        "api": "internalnelmoperatorgitrepositories",
    },
    ("InternalNelmOperatorHelmChart", "source.internal.operator-helm.deckhouse.io"): {
        "api_paths": ["apis/source.internal.operator-helm.deckhouse.io/v1/"],
        "api": "internalnelmoperatorhelmcharts",
    },
    ("InternalNelmOperatorHelmRepository", "source.internal.operator-helm.deckhouse.io"): {
        "api_paths": ["apis/source.internal.operator-helm.deckhouse.io/v1/"],
        "api": "internalnelmoperatorhelmrepositories",
    },
    ("InternalNelmOperatorOCIRepository", "source.internal.operator-helm.deckhouse.io"): {
        "api_paths": ["apis/source.internal.operator-helm.deckhouse.io/v1/"],
        "api": "internalnelmoperatorocirepositories",
    },
    # sources.knative.dev
    ("ApiServerSource", "sources.knative.dev"): {
        "api_paths": ["apis/sources.knative.dev/v1/",
                      "apis/sources.knative.dev/v1beta1/"],
        "api": "apiserversources",
    },
    ("ContainerSource", "sources.knative.dev"): {
        "api_paths": ["apis/sources.knative.dev/v1/",
                      "apis/sources.knative.dev/v1beta1/"],
        "api": "containersources",
    },
    ("IntegrationSource", "sources.knative.dev"): {
        "api_paths": ["apis/sources.knative.dev/v1alpha1/"],
        "api": "integrationsources",
    },
    ("PingSource", "sources.knative.dev"): {
        "api_paths": ["apis/sources.knative.dev/v1/",
                      "apis/sources.knative.dev/v1beta1/"],
        "api": "pingsources",
    },
    ("SinkBinding", "sources.knative.dev"): {
        "api_paths": ["apis/sources.knative.dev/v1/",
                      "apis/sources.knative.dev/v1beta1/"],
        "api": "sinkbindings",
    },
    # source.toolkit.fluxcd.io
    ("Bucket", "source.toolkit.fluxcd.io"): {
        "api_paths": ["apis/source.toolkit.fluxcd.io/v1/",
                      "apis/source.toolkit.fluxcd.io/v1beta2/"],
        "api": "buckets",
    },
    ("ExternalArtifact", "source.toolkit.fluxcd.io"): {
        "api_paths": ["apis/source.toolkit.fluxcd.io/v1/"],
        "api": "externalartifacts",
    },
    ("GitRepository", "source.toolkit.fluxcd.io"): {
        "api_paths": ["apis/source.toolkit.fluxcd.io/v1/",
                      "apis/source.toolkit.fluxcd.io/v1beta2/"],
        "api": "gitrepositories",
    },
    ("HelmChart", "source.toolkit.fluxcd.io"): {
        "api_paths": ["apis/source.toolkit.fluxcd.io/v1/",
                      "apis/source.toolkit.fluxcd.io/v1beta2/"],
        "api": "helmcharts",
    },
    ("HelmRepository", "source.toolkit.fluxcd.io"): {
        "api_paths": ["apis/source.toolkit.fluxcd.io/v1/",
                      "apis/source.toolkit.fluxcd.io/v1beta2/"],
        "api": "helmrepositories",
    },
    ("OCIRepository", "source.toolkit.fluxcd.io"): {
        "api_paths": ["apis/source.toolkit.fluxcd.io/v1/",
                      "apis/source.toolkit.fluxcd.io/v1beta2/"],
        "api": "ocirepositories",
    },
    # specs.smi-spec.io
    ("HTTPRouteGroup", "specs.smi-spec.io"): {
        "api_paths": ["apis/specs.smi-spec.io/v1alpha4/",
                      "apis/specs.smi-spec.io/v1alpha3/",
                      "apis/specs.smi-spec.io/v1alpha3/"],
        "api": "httproutegroups",
    },
    ("TCPRoute", "specs.smi-spec.io"): {
        "api_paths": ["apis/specs.smi-spec.io/v1alpha4/",
                      "apis/specs.smi-spec.io/v1alpha3/"],
        "api": "tcproutes",
    },
    ("UDPRoute", "specs.smi-spec.io"): {
        "api_paths": ["apis/specs.smi-spec.io/v1alpha4/"],
        "api": "tcproutes",
    },
    # split.smi-spec.io
    ("TrafficSplit", "split.smi-spec.io"): {
        "api_paths": ["apis/split.smi-spec.io/v1alpha4/",
                      "apis/split.smi-spec.io/v1alpha3/",
                      "apis/split.smi-spec.io/v1alpha2/",
                      "apis/split.smi-spec.io/v1alpha1/"],
        "api": "trafficsplits",
    },
    # sriovnetwork.k8snetworkplumbingwg.io
    ("DeviceAttributes", "sriovnetwork.k8snetworkplumbingwg.io"): {
        "api_paths": ["apis/sriovnetwork.k8snetworkplumbingwg.io/v1alpha1/"],
        "api": "deviceattributes",
    },
    ("SriovResourcePolicy", "sriovnetwork.k8snetworkplumbingwg.io"): {
        "api_paths": ["apis/sriovnetwork.k8snetworkplumbingwg.io/v1alpha1/"],
        "api": "sriovresourcepolicies",
    },
    # ssp.kubevirt.io
    ("SSP", "ssp.kubevirt.io"): {
        "api_paths": ["apis/ssp.kubevirt.io/v1beta3/",
                      "apis/ssp.kubevirt.io/v1beta2/"],
        "api": "ssps",
    },
    # stackconfigpolicy.k8s.elastic.co
    ("StackConfigPolicy", "stackconfigpolicy.k8s.elastic.co"): {
        "api_paths": ["apis/stackconfigpolicy.k8s.elastic.co/v1alpha1/"],
        "api": "stackconfigpolicies",
    },
    # state-snapshotter.deckhouse.io
    ("ManifestCaptureRequest", "state-snapshotter.deckhouse.io"): {
        "api_paths": ["apis/state-snapshotter.deckhouse.io/v1alpha1/"],
        "api": "manifestcapturerequests",
    },
    ("ManifestCheckpointContentChunk", "state-snapshotter.deckhouse.io"): {
        "api_paths": ["apis/state-snapshotter.deckhouse.io/v1alpha1/"],
        "api": "manifestcheckpointcontentchunks",
        "namespaced": False,
    },
    ("ManifestCheckpoint", "state-snapshotter.deckhouse.io"): {
        "api_paths": ["apis/state-snapshotter.deckhouse.io/v1alpha1/"],
        "api": "manifestcheckpoints",
        "namespaced": False,
    },
    # stats.antrea.io
    ("AntreaClusterNetworkPolicyStats", "stats.antrea.io"): {
        "api_paths": ["apis/stats.antrea.io/v1alpha1/"],
        "api": "antreaclusternetworkpolicystats",
        "namespaced": False,
    },
    ("AntreaNetworkPolicyStats", "stats.antrea.io"): {
        "api_paths": ["apis/stats.antrea.io/v1alpha1/"],
        "api": "antreanetworkpolicystats",
    },
    ("MulticastGroup", "stats.antrea.io"): {
        "api_paths": ["apis/stats.antrea.io/v1alpha1/"],
        "api": "multicastgroups",
        "namespaced": False,
    },
    ("NetworkPolicyStats", "stats.antrea.io"): {
        "api_paths": ["apis/stats.antrea.io/v1alpha1/"],
        "api": "networkpolicystats",
    },
    ("NodeLatencyStats", "stats.antrea.io"): {
        "api_paths": ["apis/stats.antrea.io/v1alpha1/"],
        "api": "nodelatencystats",
        "namespaced": False,
    },
    # status.gatekeeper.sh
    ("ConfigPodStatus", "status.gatekeeper.sh"): {
        "api_paths": ["apis/status.gatekeeper.sh/v1beta1/"],
        "api": "configpodstatuses",
    },
    ("ConnectionPodStatus", "status.gatekeeper.sh"): {
        "api_paths": ["apis/status.gatekeeper.sh/v1alpha1/"],
        "api": "connectionpodstatuses",
    },
    ("ConstraintPodStatus", "status.gatekeeper.sh"): {
        "api_paths": ["apis/status.gatekeeper.sh/v1beta1/"],
        "api": "constraintpodstatuses",
    },
    ("ConstraintTemplatePodStatus", "status.gatekeeper.sh"): {
        "api_paths": ["apis/status.gatekeeper.sh/v1beta1/"],
        "api": "constrainttemplatepodstatuses",
    },
    ("ExpansionTemplatePodStatus", "status.gatekeeper.sh"): {
        "api_paths": ["apis/status.gatekeeper.sh/v1beta1/"],
        "api": "expansiontemplatepodstatuses",
    },
    ("MutatorPodStatus", "status.gatekeeper.sh"): {
        "api_paths": ["apis/status.gatekeeper.sh/v1beta1/"],
        "api": "mutatorpodstatuses",
    },
    ("ProviderPodStatus", "status.gatekeeper.sh"): {
        "api_paths": ["apis/status.gatekeeper.sh/v1beta1/"],
        "api": "providerpodstatuses",
    },
    # storage.deckhouse.io
    ("BlockDeviceFilter", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "blockdevicefilters",
        "namespaced": False,
    },
    ("BlockDevice", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "blockdevices",
        "namespaced": False,
    },
    ("CephClusterAuthentication", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "cephclusterauthentications",
        "namespaced": False,
    },
    ("CephClusterConnection", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "cephclusterconnections",
        "namespaced": False,
    },
    ("CephMetadataBackup", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "cephmetadatabackups",
        "namespaced": False,
    },
    ("CephStorageClass", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "cephstorageclasses",
        "namespaced": False,
    },
    ("LocalStorageClass", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "localstorageclasses",
        "namespaced": False,
    },
    ("LVMLogicalVolume", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "lvmlogicalvolumes",
        "namespaced": False,
    },
    ("LVMLogicalVolumeSnapshot", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "lvmlogicalvolumesnapshots",
        "namespaced": False,
    },
    ("LVMVolumeGroup", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "lvmvolumegroups",
        "namespaced": False,
    },
    ("LVMVolumeGroupSet", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "lvmvolumegroupsets",
        "namespaced": False,
    },
    ("NFSStorageClass", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "nfsstorageclasses",
        "namespaced": False,
    },
    ("ReplicatedStorageClass", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "replicatedstorageclasses",
        "namespaced": False,
    },
    ("ReplicatedStorageMetadataBackup", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "replicatedstoragemetadatabackups",
        "namespaced": False,
    },
    ("ReplicatedStoragePool", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "replicatedstoragepools",
        "namespaced": False,
    },
    ("VolumeCaptureRequest", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "volumecapturerequests",
    },
    ("VolumeRestoreRequest", "storage.deckhouse.io"): {
        "api_paths": ["apis/storage.deckhouse.io/v1alpha1/"],
        "api": "volumerestorerequests",
    },
    # storage.loft.sh
    ("AccessKey", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "accesskeys",
        "namespaced": False,
    },
    ("App", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "apps",
        "namespaced": False,
    },
    ("ClusterAccess", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "clusteraccesses",
        "namespaced": False,
    },
    ("ClusterQuota", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "clusterquotas",
        "namespaced": False,
    },
    ("ClusterRoleTemplate", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "clusterroletemplates",
        "namespaced": False,
    },
    ("Cluster", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "clusters",
        "namespaced": False,
    },
    ("LocalClusterAccess", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "localclusteraccesses",
        "namespaced": False,
    },
    ("LocalTeam", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "localteams",
        "namespaced": False,
    },
    ("LocalUser", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "localusers",
        "namespaced": False,
    },
    ("Project", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "projects",
        "namespaced": False,
    },
    ("SharedSecret", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "sharedsecrets",
    },
    ("SpaceConstraint", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "spaceconstraints",
        "namespaced": False,
    },
    ("SpaceInstance", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "spaceinstances",
    },
    ("SpaceTemplate", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "spacetemplates",
        "namespaced": False,
    },
    ("Task", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "tasks",
        "namespaced": False,
    },
    ("Team", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "teams",
        "namespaced": False,
    },
    ("User", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "users",
        "namespaced": False,
    },
    ("VirtualClusterInstance", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "virtualclusterinstances",
    },
    ("VirtualCluster", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "virtualclusters",
    },
    ("VirtualClusterTemplate", "storage.loft.sh"): {
        "api_paths": ["apis/storage.loft.sh/v1/"],
        "api": "virtualclustertemplates",
        "namespaced": False,
    },
    # sts.min.io
    ("PolicyBinding", "sts.min.io"): {
        "api_paths": ["apis/sts.min.io/v1beta1/"],
        "api": "policybindings",
    },
    # syncset.gatekeeper.sh
    ("SyncSet", "syncset.gatekeeper.sh"): {
        "api_paths": ["apis/syncset.gatekeeper.sh/v1alpha1/"],
        "api": "syncsets",
        "namespaced": False,
    },
    # system.antrea.io
    ("AntreaControllerInfo", "system.antrea.io"): {
        "api_paths": ["apis/system.antrea.io/v1beta1/"],
        "api": "controllerinfos",
        "namespaced": False,
    },
    # tekton.dev
    ("ClusterTask", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1beta1/"],
        "api": "clustertasks",
        "namespaced": False,
    },
    ("CustomRun", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1beta1/"],
        "api": "customruns",
    },
    ("PipelineResource", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1alpha1/"],
        "api": "pipelineresources",
    },
    ("PipelineRun", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1/",
                      "apis/tekton.dev/v1beta1/"],
        "api": "pipelineruns",
    },
    ("Pipeline", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1/",
                      "apis/tekton.dev/v1beta1/"],
        "api": "pipelines",
    },
    ("Run", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1alpha1/"],
        "api": "runs",
    },
    ("StepAction", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1beta1/"],
        "api": "stepactions",
    },
    ("TaskRun", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1/",
                      "apis/tekton.dev/v1beta1/"],
        "api": "taskruns",
    },
    ("Task", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1/",
                      "apis/tekton.dev/v1beta1/"],
        "api": "tasks",
    },
    ("VerificationPolicy", "tekton.dev"): {
        "api_paths": ["apis/tekton.dev/v1alpha1/"],
        "api": "verificationpolicies",
    },
    # telemetry.cattle.io
    ("SecretRequest", "telemetry.cattle.io"): {
        "api_paths": ["apis/telemetry.cattle.io/v1/"],
        "api": "secretrequests",
        "namespaced": False,
    },
    # telemetry.intel.com
    ("TASPolicy", "telemetry.intel.com"): {
        "api_paths": ["apis/telemetry.intel.com/v1alpha1/"],
        "api": "taspolicies",
    },
    # telemetry.istio.io
    ("Telemetry", "telemetry.istio.io"): {
        "api_paths": ["apis/telemetry.istio.io/v1/",
                      "apis/telemetry.istio.io/v1alpha1/"],
        "api": "telemetries",
    },
    # template.kubevirt.io
    ("VirtualMachineTemplateRequest", "template.kubevirt.io"): {
        "api_paths": ["apis/template.kubevirt.io/v1beta1/"],
        "api": "virtualmachinetemplaterequests",
    },
    ("VirtualMachineTemplate", "template.kubevirt.io"): {
        "api_paths": ["apis/template.kubevirt.io/v1beta1/"],
        "api": "virtualmachinetemplates",
    },
    # template.openshift.io
    ("BrokerTemplateInstance", "template.openshift.io"): {
        "api_paths": ["apis/template.openshift.io/v1/"],
        "api": "brokertemplateinstances",
        "namespaced": False,
    },
    ("TemplateInstance", "template.openshift.io"): {
        "api_paths": ["apis/template.openshift.io/v1/"],
        "api": "templateinstances",
    },
    ("Template", "template.openshift.io"): {
        "api_paths": ["apis/template.openshift.io/v1/"],
        "api": "templates",
    },
    # templates.gatekeeper.sh
    ("ConstraintTemplate", "templates.gatekeeper.sh"): {
        "api_paths": ["apis/templates.gatekeeper.sh/v1/"],
        "api": "constrainttemplates",
        "namespaced": False,
    },
    # tempo.grafana.com
    ("TempoMonolithic", "tempo.grafana.com"): {
        "api_paths": ["apis/tempo.grafana.com/v1alpha1/"],
        "api": "tempomonolithics",
    },
    ("TempoStack", "tempo.grafana.com"): {
        "api_paths": ["apis/tempo.grafana.com/v1alpha1/"],
        "api": "tempostacks",
    },
    # tenancy.kiosk.sh
    ("Account", "tenancy.kiosk.sh"): {
        "api_paths": ["apis/tenancy.kiosk.sh/v1alpha1/"],
        "api": "accounts",
        "namespaced": False,
        "deprecated": "tenancy.kiosk.sh/v1alpha1",
    },
    ("Space", "tenancy.kiosk.sh"): {
        "api_paths": ["apis/tenancy.kiosk.sh/v1alpha1/"],
        "api": "spaces",
        "namespaced": False,
        "deprecated": "tenancy.kiosk.sh/v1alpha1",
    },
    # tensorboard.kubeflow.org
    ("Tensorboard", "tensorboard.kubeflow.org"): {
        "api_paths": ["apis/tensorboard.kubeflow.org/v1alpha1/"],
        "api": "tensorboards",
    },
    # tinkerbell.org
    ("Hardware", "tinkerbell.org"): {
        "api_paths": ["apis/tinkerbell.org/v1alpha1/"],
        "api": "hardware",
    },
    ("Template", "tinkerbell.org"): {
        "api_paths": ["apis/tinkerbell.org/v1alpha1/"],
        "api": "templates",
    },
    ("WorkflowData", "tinkerbell.org"): {
        "api_paths": ["apis/tinkerbell.org/v1alpha1/"],
        "api": "workflowdata",
    },
    ("Workflow", "tinkerbell.org"): {
        "api_paths": ["apis/tinkerbell.org/v1alpha1/"],
        "api": "workflows",
    },
    # topology.volcano.sh
    ("HyperNode", "topology.volcano.sh"): {
        "api_paths": ["apis/topology.volcano.sh/v1alpha1/"],
        "api": "hypernodes",
        "namespaced": False,
    },
    # topolvm.io
    ("LogicalVolume", "topolvm.io"): {
        "api_paths": ["apis/topolvm.io/v1/"],
        "api": "logicalvolumes",
        "namespaced": False,
    },
    # tracee.aquasec.com
    ("Policy", "tracee.aquasec.com"): {
        "api_paths": ["apis/tracee.aquasec.com/v1beta1/"],
        "api": "policies",
        "namespaced": False,
    },
    # traefik.io
    ("IngressRoute", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "ingressroutes",
    },
    ("IngressRouteTCP", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "ingressroutetcps",
    },
    ("IngressRouteUDP", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "ingressrouteudps",
    },
    ("Middleware", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "middlewares",
    },
    ("MiddlewareTCP", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "middlewaretcps",
    },
    ("ServersTransport", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "serverstransports",
    },
    ("ServersTransportTCP", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "serverstransporttcps",
    },
    ("TLSOption", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "tlsoptions",
    },
    ("TLSStore", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "tlsstores",
    },
    ("TraefikService", "traefik.io"): {
        "api_paths": ["apis/traefik.io/v1alpha1/"],
        "api": "traefikservices",
    },
    # trainer.kubeflow.org
    ("ClusterTrainingRuntime", "trainer.kubeflow.org"): {
        "api_paths": ["apis/trainer.kubeflow.org/v1alpha1/"],
        "api": "clustertrainingruntimes",
        "namespaced": False,
    },
    ("OptimizationJob", "trainer.kubeflow.org"): {
        "api_paths": ["apis/trainer.kubeflow.org/v1alpha1/"],
        "api": "optimizationjobs",
    },
    ("TrainingRuntime", "trainer.kubeflow.org"): {
        "api_paths": ["apis/trainer.kubeflow.org/v1alpha1/"],
        "api": "trainingruntimes",
    },
    ("TrainJob", "trainer.kubeflow.org"): {
        "api_paths": ["apis/trainer.kubeflow.org/v1alpha1/"],
        "api": "trainjobs",
    },
    # triggers.tekton.dev
    ("ClusterInterceptor", "triggers.tekton.dev"): {
        "api_paths": ["apis/triggers.tekton.dev/v1alpha1/"],
        "api": "clusterinterceptors",
        "namespaced": False,
    },
    ("ClusterTriggerBinding", "triggers.tekton.dev"): {
        "api_paths": ["apis/triggers.tekton.dev/v1beta1/"],
        "api": "clustertriggerbindings",
        "namespaced": False,
    },
    ("EventListener", "triggers.tekton.dev"): {
        "api_paths": ["apis/triggers.tekton.dev/v1beta1/"],
        "api": "eventlisteners",
    },
    ("Interceptor", "triggers.tekton.dev"): {
        "api_paths": ["apis/triggers.tekton.dev/v1alpha1/"],
        "api": "interceptors",
    },
    ("TriggerBinding", "triggers.tekton.dev"): {
        "api_paths": ["apis/triggers.tekton.dev/v1beta1/"],
        "api": "triggerbindings",
    },
    ("Trigger", "triggers.tekton.dev"): {
        "api_paths": ["apis/triggers.tekton.dev/v1beta1/"],
        "api": "triggers",
    },
    ("TriggerTemplate", "triggers.tekton.dev"): {
        "api_paths": ["apis/triggers.tekton.dev/v1beta1/"],
        "api": "triggertemplates",
    },
    # trust.cert-manager.io
    ("Bundle", "trust.cert-manager.io"): {
        "api_paths": ["apis/trust.cert-manager.io/v1alpha1/"],
        "api": "bundles",
        "namespaced": False,
    },
    # trustedservices.intel.com
    ("TdxQuoteGenerationService", "trustedservices.intel.com"): {
        "api_paths": ["apis/trustedservices.intel.com/v1/"],
        "api": "tdxquotegenerationservices",
        "namespaced": False,
    },
    # tuned.openshift.io
    ("Profile", "tuned.openshift.io"): {
        "api_paths": ["apis/tuned.openshift.io/v1/"],
        "api": "profiles",
    },
    ("Tuned", "tuned.openshift.io"): {
        "api_paths": ["apis/tuned.openshift.io/v1/"],
        "api": "tuneds",
    },
    # turtles-capi.cattle.io
    ("CAPIProvider", "turtles-capi.cattle.io"): {
        "api_paths": ["apis/turtles-capi.cattle.io/v1alpha1/"],
        "api": "capiproviders",
    },
    ("ClusterctlConfig", "turtles-capi.cattle.io"): {
        "api_paths": ["apis/turtles-capi.cattle.io/v1alpha1/"],
        "api": "clusterctlconfigs",
    },
    # ui.cattle.io
    ("NavLink", "ui.cattle.io"): {
        "api_paths": ["apis/ui.cattle.io/v1/"],
        "api": "navlinks",
        "namespaced": False,
    },
    # upgrade.cattle.io
    ("Plan", "upgrade.cattle.io"): {
        "api_paths": ["apis/upgrade.cattle.io/v1/"],
        "api": "plans",
    },
    # user.openshift.io
    ("Group", "user.openshift.io"): {
        "api_paths": ["apis/user.openshift.io/v1/"],
        "api": "groups",
        "namespaced": False,
    },
    ("Identity", "user.openshift.io"): {
        "api_paths": ["apis/user.openshift.io/v1/"],
        "api": "identities",
        "namespaced": False,
    },
    ("User", "user.openshift.io"): {
        "api_paths": ["apis/user.openshift.io/v1/"],
        "api": "users",
        "namespaced": False,
    },
    #   ("UserIdentityMapping", "user.openshift.io"): {
    #       "api_paths": ["apis/user.openshift.io/v1/"],
    #       "api": "useridentitymappings",
    #       "namespaced": False,
    #   },
    # velero.io
    ("BackupRepository", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "backuprepositories",
    },
    ("Backup", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "backups",
    },
    ("BackupStorageLocation", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "backupstoragelocations",
    },
    ("DataDownload", "velero.io"): {
        "api_paths": ["apis/velero.io/v2alpha1/"],
        "api": "datadownloads",
    },
    ("DataUpload", "velero.io"): {
        "api_paths": ["apis/velero.io/v2alpha1/"],
        "api": "datauploads",
    },
    ("DeleteBackupRequest", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "deletebackuprequests",
    },
    ("DownloadRequest", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "downloadrequests",
    },
    ("PodVolumeBackup", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "podvolumebackups",
    },
    ("PodVolumeRestore", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "podvolumerestores",
    },
    ("Restore", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "restores",
    },
    ("Schedule", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "schedules",
    },
    ("ServerStatusRequest", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "serverstatusrequests",
    },
    ("VolumeSnapshotLocation", "velero.io"): {
        "api_paths": ["apis/velero.io/v1/"],
        "api": "volumesnapshotlocations",
    },
    # virt.virtink.smartx.com
    ("VirtualMachine", "virt.virtink.smartx.com"): {
        "api_paths": ["apis/virt.virtink.smartx.com/v1alpha1/"],
        "api": "virtualmachines",
    },
    ("VirtualMachineMigration", "virt.virtink.smartx.com"): {
        "api_paths": ["apis/virt.virtink.smartx.com/v1alpha1/"],
        "api": "virtualmachinemigrations",
    },
    # virtualization.deckhouse.io
    ("ClusterVirtualImage", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "clustervirtualimages",
        "namespaced": False,
    },
    ("NodeUSBDevice", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "nodeusbdevices",
        "namespaced": False,
    },
    ("USBDevice", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "usbdevices",
    },
    ("VirtualDisk", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualdisks",
    },
    ("VirtualDiskSnapshot", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualdisksnapshots",
    },
    ("VirtualImage", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualimages",
    },
    ("VirtualMachineBlockDeviceAttachment", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachineblockdeviceattachments",
    },
    ("VirtualMachineIPAddress", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachineipaddresses",
    },
    ("VirtualMachineIPAddressLease", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachineipaddressleases",
        "namespaced": False,
    },
    ("VirtualMachineMACAddress", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachinemacaddresses",
    },
    ("VirtualMachineMACAddressLease", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachinemacaddressleases",
        "namespaced": False,
    },
    ("VirtualMachineOperation", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachineoperations",
    },
    ("VirtualMachinePool", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachinepools",
    },
    ("VirtualMachine", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachines",
    },
    ("VirtualMachineSnapshotOperation", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachinesnapshotoperations",
    },
    ("VirtualMachineSnapshot", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha2/"],
        "api": "virtualmachinesnapshots",
    },
    ("VirtualMachineClass", "virtualization.deckhouse.io"): {
        "api_paths": ["apis/virtualization.deckhouse.io/v1alpha3/"],
        "api": "virtualmachineclasses",
        "namespaced": False,
    },
    # webconsole.openshift.io
    ("OpenShiftWebConsoleConfig", "webconsole.openshift.io"): {
        "api_paths": ["apis/webconsole.openshift.io/v1/"],
        "api": "openshiftwebconsoleconfigs",
        "namespaced": False,
    },
    # wgpolicyk8s.io
    ("ClusterPolicyReport", "wgpolicyk8s.io"): {
        "api_paths": ["apis/wgpolicyk8s.io/v1alpha2/"],
        "api": "clusterpolicyreports",
        "namespaced": False,
    },
    ("PolicyReport", "wgpolicyk8s.io"): {
        "api_paths": ["apis/wgpolicyk8s.io/v1alpha2/"],
        "api": "policyreports",
    },
    # whereabouts.cni.cncf.io
    ("IPPool", "whereabouts.cni.cncf.io"): {
        "api_paths": ["apis/whereabouts.cni.cncf.io/v1alpha1/"],
        "api": "ippools",
    },
    ("NodeSlicePool", "whereabouts.cni.cncf.io"): {
        "api_paths": ["apis/whereabouts.cni.cncf.io/v1alpha1/"],
        "api": "nodeslicepools",
    },
    ("OverlappingRangeIPReservation", "whereabouts.cni.cncf.io"): {
        "api_paths": ["apis/whereabouts.cni.cncf.io/v1alpha1/"],
        "api": "overlappingrangeipreservations",
    },
    # workload.codeflare.dev
    ("AppWrapper", "workload.codeflare.dev"): {
        "api_paths": ["apis/workload.codeflare.dev/v1beta2/"],
        "api": "appwrappers",
    },
    # workload.linkerd.io
    ("ExternalWorkload", "workload.linkerd.io"): {
        "api_paths": ["apis/workload.linkerd.io/v1beta1/"],
        "api": "externalworkloads",
    },
    # workspace.jupyter.org
    ("WorkspaceAccessStrategy", "workspace.jupyter.org"): {
        "api_paths": ["apis/workspace.jupyter.org/v1alpha1/"],
        "api": "workspaceaccessstrategies",
    },
    ("Workspace", "workspace.jupyter.org"): {
        "api_paths": ["apis/workspace.jupyter.org/v1alpha1/"],
        "api": "workspaces",
    },
    ("WorkspaceTemplate", "workspace.jupyter.org"): {
        "api_paths": ["apis/workspace.jupyter.org/v1alpha1/"],
        "api": "workspacetemplates",
    },
    # xgboostjob.kubeflow.org
    ("XGBoostJob", "kubeflow.org"): {
        "api_paths": ["apis/kubeflow.org/v1/"],
        "api": "xgboostjobs",
    },
}

kubernetes_resource_types: dict[tuple[str, str], str] = {
    ("AntreaAgentInfo", "crd.antrea.io"): "[antrea_agent_info]",
    ("AntreaControllerInfo", "crd.antrea.io"): "[antrea_controller_info]",
    ("CiliumEndpoint", "cilium.io"): "[cilium_endpoint]",
    ("ConfigAuditReport", "aquasecurity.github.io"): "[report]",
    ("ConfigMap", ""): "[configmap]",
    ("Container", ""): "[container]",
    ("Controller", ""): "[controller]",
    ("ControllerRevision", "apps"): "[controller_revision]",
    ("CronJob", "batch"): "[job_controller]",
    ("DaemonSet", "apps"): "[controller]",
    ("Deployment", "apps"): "[controller]",
    ("Endpoints", ""): "[endpoints]",
    ("EndpointSlice", "discovery.k8s.io"): "[endpoint_slice]",
    ("EphemeralContainer", ""): "[ephemeral_container]",
    ("ExposedSecretReport", "aquasecurity.github.io"): "[report]",
    ("Event", ""): "[event]",
    ("Event", "events.k8s.io"): "[event]",
    ("HorizontalPodAutoscaler", "autoscaling"): "[pod_autoscaler]",
    ("InfraAssessmentReport", "aquasecurity.github.io"): "[report]",
    ("Ingress", "networking.k8s.io"): "[ingress]",
    ("InitContainer", ""): "[init_container]",
    ("Job", "batch"): "[controller]",
    ("Lease", "coordination.k8s.io"): "[lease]",
    ("LimitRange", ""): "[limit]",
    ("MutatingWebhookConfiguration", "admissionregistration.k8s.io"): "[webhook_configuration]",
    ("Node", ""): "[node]",
    ("PersistentVolume", ""): "[volume]",
    ("PersistentVolumeClaim", ""): "[volume_claim]",
    ("Pod", ""): "[pod]",
    ("PodDisruptionBudget", "policy"): "[pod_disruption_budget]",
    ("PodMetrics", "metrics.k8s.io"): "[pod_metrics]",
    ("PriorityClass", "scheduling.k8s.io"): "[priority_class]",
    ("ReplicaSet", "apps"): "[controller]",
    ("ReplicationController", ""): "[controller]",
    ("ResourceClaim", "resource.k8s.io"): "[resource_claim]",
    ("Role", "rbac.authorization.k8s.io"): "[role]",
    ("RoleBinding", "rbac.authorization.k8s.io"): "[role_binding]",
    ("Rollout", "argoproj.io"): "[controller]",
    ("RuntimeClass", "node.k8s.io"): "[runtime_class]",
    ("SbomReport", "aquasecurity.github.io"): "[report]",
    ("Scheduler", ""): "[scheduler]",
    ("Secret", ""): "[secret]",
    ("Service", ""): "[service]",
    ("ServiceAccount", ""): "[service_account]",
    ("ServiceEntry", ""): "[service_entry]",
    ("StatefulSet", "apps"): "[controller]",
    ("TASPolicy", "telemetry.intel.com"): "[scheduling_policy]",
    ("TFJob", "kubeflow.org"): "[controller]",
    ("ValidatingWebhookConfiguration", "admissionregistration.k8s.io"): "[webhook_configuration]",
    ("VulnerabilityReport", "aquasecurity.github.io"): "[report]",
    ("Workflow", "argoproj.io"): "[controller]",
}

# A dict that will be populated with K8s resources that we don't support
unknown_kubernetes_resources: dict[tuple[str, str], dict[str, list[str] | str | bool]] = {
}

# Known Event reasons and their default formatting;
# the type hint here should really be ThemeAttr, but we use "ThemeAttr" to avoid interdependencies.
event_reasons: dict[str, Any] = {
}

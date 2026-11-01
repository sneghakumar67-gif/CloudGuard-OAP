def calculate_kubernetes_risk(action: str) -> dict:

    # ---------------------------------------------
    # READ-ONLY ACTIONS
    # ---------------------------------------------

    if action.startswith("k8s.get_"):
        return {
            "risk_level": "LOW",
            "risk_score": 10,
            "blast_radius": "CLUSTER_READ_ONLY",
            "reasons": [
                "Read-only Kubernetes operation"
            ]
        }

    # ---------------------------------------------
    # RESTART DEPLOYMENT
    # ---------------------------------------------

    if action == "k8s.restart_deployment":
        return {
            "risk_level": "MEDIUM",
            "risk_score": 40,
            "blast_radius": "DEPLOYMENT",
            "reasons": [
                "Deployment pods will be restarted",
                "Application availability may be temporarily affected"
            ]
        }

    # ---------------------------------------------
    # SCALE DEPLOYMENT
    # ---------------------------------------------

    if action == "k8s.scale_deployment":
        return {
            "risk_level": "MEDIUM",
            "risk_score": 50,
            "blast_radius": "DEPLOYMENT",
            "reasons": [
                "Deployment replica count will change",
                "Application capacity and availability may be affected"
            ]
        }

    # ---------------------------------------------
    # DELETE DEPLOYMENT
    # ---------------------------------------------

    if action == "k8s.delete_deployment":
        return {
            "risk_level": "HIGH",
            "risk_score": 80,
            "blast_radius": "DEPLOYMENT",
            "reasons": [
                "Deployment deletion is destructive",
                "Application workloads may become unavailable"
            ]
        }

    # ---------------------------------------------
    # DELETE NAMESPACE
    # ---------------------------------------------

    if action == "k8s.delete_namespace":
        return {
            "risk_level": "CRITICAL",
            "risk_score": 100,
            "blast_radius": "NAMESPACE",
            "reasons": [
                "Namespace deletion is highly destructive",
                "Multiple workloads and resources may be permanently removed"
            ]
        }

    # ---------------------------------------------
    # UNKNOWN ACTION
    # ---------------------------------------------

    return {
        "risk_level": "HIGH",
        "risk_score": 80,
        "blast_radius": "UNKNOWN",
        "reasons": [
            "Unknown Kubernetes action"
        ]
    }

# ---------------------------------------------------------
# CloudGuard-OAP Risk + Blast Radius Engine
# ---------------------------------------------------------

def calculate_risk(image: str, flags: list[str]) -> dict:
    score = 10
    reasons = []
    blast_radius = "CONTAINER"

    # Port exposure
    if "-p" in flags or "--publish" in flags:
        score += 20
        blast_radius = "NETWORK"
        reasons.append("Container exposes a host port")

    # Privileged execution
    if "--privileged" in flags:
        score += 70
        blast_radius = "HOST"
        reasons.append("Privileged container requested")

    # Full Linux capabilities
    if "--cap-add=ALL" in flags:
        score += 70
        blast_radius = "HOST"
        reasons.append("All Linux capabilities requested")

    # Determine risk level
    if score >= 70:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "risk_level": level,
        "risk_score": score,
        "blast_radius": blast_radius,
        "reasons": reasons
    }# ---------------------------------------------------------
# CloudGuard-OAP Risk + Blast Radius Engine
# ---------------------------------------------------------

def calculate_risk(image: str, flags: list[str]) -> dict:
    score = 10
    reasons = []
    blast_radius = "CONTAINER"

    # Port exposure
    if "-p" in flags or "--publish" in flags:
        score += 20
        blast_radius = "NETWORK"
        reasons.append("Container exposes a host port")

    # Privileged execution
    if "--privileged" in flags:
        score += 70
        blast_radius = "HOST"
        reasons.append("Privileged container requested")

    # Full Linux capabilities
    if "--cap-add=ALL" in flags:
        score += 70
        blast_radius = "HOST"
        reasons.append("All Linux capabilities requested")

    # Determine risk level
    if score >= 70:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "risk_level": level,
        "risk_score": score,
        "blast_radius": blast_radius,
        "reasons": reasons
    }

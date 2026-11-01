from policy_engine import evaluate_docker_policy


tests = [
    ("nginx", []),
    ("ubuntu", []),
    ("redis", []),
    ("nginx", ["--privileged"]),
    ("nginx", ["--cap-add=ALL"]),
    ("nginx", ["-p", "3000:80"])
]


for image, flags in tests:
    result = evaluate_docker_policy(image, flags)

    print(f"Image: {image}")
    print(f"Flags: {flags}")
    print(f"Decision: {result}")
    print("-" * 50)

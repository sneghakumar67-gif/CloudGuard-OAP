from docker_executor import create_container


print("TEST 1: Safe request")
result = create_container("nginx", [])
print(result)


print("\nTEST 2: Dangerous request")
result = create_container("nginx", ["--privileged"])
print(result)

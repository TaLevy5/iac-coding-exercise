package example

import future.keywords.in

# Task 1: vmSize must be from the Standard_B series.
# Any other series is a financial risk.
analyze[risk_path] {
	some i, resource in input.resources
	resource.type == "Microsoft.Compute/virtualMachines"
	vmSize := resource.properties.hardwareProfile.vmSize
	not startswith(vmSize, "Standard_B")
	risk_path := sprintf("resources.%d.properties.hardwareProfile.vmSize", [i])
}

# Task 2: securityType must be "TrustedLaunch".
# A missing field is also a risk — output the closest existing parent path.

# Case A: securityType exists but is not "TrustedLaunch".
analyze[risk_path] {
	some i, resource in input.resources
	resource.type == "Microsoft.Compute/virtualMachines"
	sp := resource.properties.securityProfile
	st := sp.securityType
	st != "TrustedLaunch"
	risk_path := sprintf("resources.%d.properties.securityProfile.securityType", [i])
}

# Case B: securityProfile exists but securityType is absent.
analyze[risk_path] {
	some i, resource in input.resources
	resource.type == "Microsoft.Compute/virtualMachines"
	sp := resource.properties.securityProfile
	not ("securityType" in object.keys(sp))
	risk_path := sprintf("resources.%d.properties.securityProfile", [i])
}

# Case C: securityProfile is absent — closest existing parent is properties.
analyze[risk_path] {
	some i, resource in input.resources
	resource.type == "Microsoft.Compute/virtualMachines"
	is_object(resource.properties)
	not ("securityProfile" in object.keys(resource.properties))
	risk_path := sprintf("resources.%d.properties", [i])
}

# Case D: properties is absent — closest existing parent is the resource itself.
analyze[risk_path] {
	some i, resource in input.resources
	resource.type == "Microsoft.Compute/virtualMachines"
	not resource.properties
	risk_path := sprintf("resources.%d", [i])
}
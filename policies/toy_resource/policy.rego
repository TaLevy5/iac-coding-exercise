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
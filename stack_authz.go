package main

// canViewStacks reports whether the caller may see compose stacks at all: any
// deployment permission, or a permission to operate (start/stop/restart) them.
func canViewStacks(c *UserClaims) bool {
	return hasAnyDeploymentPermission(c) || c.CanStart || c.CanStop || c.CanRestart
}

// canReadStackSecrets reports whether the caller may read a stack's .env
// content, which routinely holds credentials. Only editors and admins may.
func canReadStackSecrets(c *UserClaims) bool {
	return c.IsAdmin || c.CanEditDeployments
}

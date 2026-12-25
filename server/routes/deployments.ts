import { Router } from 'express';
import { requireAuth } from '../security/middleware.ts';
import { registerDeploymentActionRoutes } from './deployments/actionRoutes.ts';
import { registerDeploymentLifecycleRoutes } from './deployments/lifecycleRoutes.ts';
import { registerDeploymentPreflightRoutes } from './deployments/preflightRoutes.ts';
import { registerDeploymentWindowRoutes } from './deployments/windowRoutes.ts';

export function createDeploymentsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  // Sequence: Readiness/Preflight -> Approvals/Cancel/Create -> Backups/Maintenance Windows -> Execute/Reboot/Rollback
  registerDeploymentPreflightRoutes(router);
  registerDeploymentLifecycleRoutes(router);
  registerDeploymentWindowRoutes(router);
  registerDeploymentActionRoutes(router);

  return router;
}

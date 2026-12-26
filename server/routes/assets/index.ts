import { Router } from 'express';
import { requireAuth } from '../../security/middleware.ts';
import { registerAssetCrudRoutes } from './crudRoutes.ts';
import { registerAssetDomainDiscoveryRoutes } from './domainDiscoveryRoutes.ts';
import { registerAssetDomainImportRoutes } from './domainImportRoutes.ts';
import { registerAssetGroupRoutes } from './groupRoutes.ts';
import { registerAssetInstallRoutes } from './installRoutes.ts';
import { registerAssetScanRoutes } from './scanRoutes.ts';

export function createAssetsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  // Sequence: Read/CRUD -> Live Scans -> AD/Network Domain Discovery -> Host Import -> MSI/Software Install -> Groups
  registerAssetCrudRoutes(router);
  registerAssetScanRoutes(router);
  registerAssetDomainDiscoveryRoutes(router);
  registerAssetDomainImportRoutes(router);
  registerAssetInstallRoutes(router);
  registerAssetGroupRoutes(router);

  return router;
}

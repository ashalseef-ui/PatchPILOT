import { Router } from 'express';
import { requireAuth } from '../security/middleware.ts';
import { registerAssetCrudRoutes } from './assets/crudRoutes.ts';
import { registerAssetDomainDiscoveryRoutes } from './assets/domainDiscoveryRoutes.ts';
import { registerAssetDomainImportRoutes } from './assets/domainImportRoutes.ts';
import { registerAssetGroupRoutes } from './assets/groupRoutes.ts';
import { registerAssetInstallRoutes } from './assets/installRoutes.ts';
import { registerAssetScanRoutes } from './assets/scanRoutes.ts';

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

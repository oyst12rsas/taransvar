-- Keep the legacy hotspot maintenance queue on hotspotSetup. Safe to run on
-- fresh and upgraded MySQL/MariaDB databases.
SET @has_hotspot_setup = (
  SELECT COUNT(*) FROM information_schema.tables
  WHERE table_schema = DATABASE() AND table_name = 'hotspotSetup'
);

SET @migration_sql = IF(@has_hotspot_setup > 0 AND NOT EXISTS (
  SELECT 1 FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'hotspotSetup'
    AND column_name = 'lastAccessUpdate'
), 'ALTER TABLE hotspotSetup ADD COLUMN lastAccessUpdate TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP', 'SELECT 1');
PREPARE hotspot_maintenance_migration FROM @migration_sql;
EXECUTE hotspot_maintenance_migration;
DEALLOCATE PREPARE hotspot_maintenance_migration;

SET @migration_sql = IF(@has_hotspot_setup > 0 AND NOT EXISTS (
  SELECT 1 FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'hotspotSetup'
    AND column_name = 'lastAccessUpdatePoll'
), 'ALTER TABLE hotspotSetup ADD COLUMN lastAccessUpdatePoll TIMESTAMP NULL DEFAULT NULL', 'SELECT 1');
PREPARE hotspot_maintenance_migration FROM @migration_sql;
EXECUTE hotspot_maintenance_migration;
DEALLOCATE PREPARE hotspot_maintenance_migration;

SET @migration_sql = IF(@has_hotspot_setup > 0 AND NOT EXISTS (
  SELECT 1 FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'hotspotSetup'
    AND column_name = 'maintenanceRequest'
), 'ALTER TABLE hotspotSetup ADD COLUMN maintenanceRequest VARCHAR(200) DEFAULT NULL', 'SELECT 1');
PREPARE hotspot_maintenance_migration FROM @migration_sql;
EXECUTE hotspot_maintenance_migration;
DEALLOCATE PREPARE hotspot_maintenance_migration;

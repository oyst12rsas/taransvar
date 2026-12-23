-- Remember a subscriber's authenticated device so a returning hotspot client
-- can resume its session even when DHCP assigns a different address.
CREATE TABLE IF NOT EXISTS hotspotSubscriberDevice (
  deviceKey CHAR(17) NOT NULL,
  sessionId INT(11) NOT NULL,
  boundTime TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  lastSeen TIMESTAMP NULL DEFAULT NULL,
  PRIMARY KEY (deviceKey),
  KEY hotspotSubscriberDevice_session (sessionId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

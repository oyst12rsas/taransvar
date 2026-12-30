#version 42 (250226)
alter table setup add hotspot bit(1) not null default b'1' after doOther;
alter table setup add isGlobalDbServer bit(1) not null default b'0' after hotspot;
update setup set dbVersion = 42;

#version 43 (250305)
alter table setup add ssid varchar(150) not null default "" after hotspot;
create table loginAttempt (
	loginAttemptId int unsigned not null auto_increment,
	theTime timestamp not null default current_timestamp,
	ip int unsigned not null,
	username varchar(100),
	password varchar(100),
	primary key(loginAttemptId)
);
alter table user add suspendedUntil timestamp null;
alter table user add suspendedMinutes timestamp null;
update setup set dbVersion = 43;

#version 44 (250305)
alter table setup add suspendHotspotLoginUntil timestamp;
alter table setup add suspendGKLoginUntil timestamp;
alter table setup add requestReboot bit(1) not null default b'0' after doOther;
update setup set dbVersion = 44;

#version 45 (250305)
alter table setup add requestShutdown bit(1) not null default b'0' after requestReboot;
update setup set dbVersion = 45;

#version 46 (250317)
alter table access add updated timestamp not null default current_timestamp;
update setup set dbVersion = 46;

#version 47 (250318)
alter table radcheck add name varchar(100) not null default '' after username;
alter table radcheck modify value varchar(255);
alter table radcheck add createdTime timestamp not null default current_timestamp after phone;
alter table radcheck add last_login timestamp null after createdTime;
update setup set dbVersion = 47;

#version 48 (250318)
alter table session add id int(11) null after sessionid;
update setup set dbVersion = 48;

#version 49 (250318)
alter table session modify username varchar(150);
update setup set dbVersion = 49;

#version 50 (260311)
alter table setup add dontDmesgIPs varchar(150);
update setup set dbVersion = 50;

#version 51 (260311)
alter table setup add nickname varchar(100);
update setup set dbVersion = 51;

#version 52 (260324)
alter table pendingWget add reply varchar(255);
alter table partner add infoAdmin varchar(255);
alter table partner add infoTech varchar(255);
alter table partner add infoSharePartner varchar(255);
alter table partner add infoSharePartners varchar(255);
alter table unit add infoSharePartner varchar(255);
alter table unit add infoSharePartners varchar(255);
alter table unit add foreignUnitId int(11) null after ownerId;
update setup set dbVersion = 52;

#version 53 (260324)
alter table unit drop column infoSharePartner;
alter table unit drop column infoSharePartners;
alter table unit drop column foreignUnitId;
alter table internalInfections add infoSharePartner varchar(255);
alter table internalInfections add infoSharePartners varchar(255);
alter table internalInfections add foreignUnitId int(11) null after unitId;
update setup set dbVersion = 53;

#version 54 (260326)
alter table internalInfections add severity int not null default 0;
alter table internalInfections add botnetId int null;
update setup set dbVersion = 54;

#version 55 (260331)
alter table hackReport add infoSharePartners varchar(255);
alter table hackReport add severity int not null default 0;
alter table hackReport add botnetId int null;
alter table hackReport add partnerId int null;
alter table hackReport add infectionId int null;
alter table hackReport add remoteUnitId int null;
alter table hackReport modify status varchar(255);
update setup set dbVersion = 55;

#version 56 (260409)
create table syslog (
	syslogId int unsigned not null auto_increment, 
	senderIp int unsigned not null, 
    senderPort smallint unsigned not null,
	created timestamp not null default current_timestamp,
    pri integer null,
    facility integer null,
    severity integer null,
	hostname varchar(256),
    tag varchar(128),
    message text,
    rawmessage text,
	isSyslog tinyint null,
	primary key(syslogId)
);
create table syslogThreat(
	syslogThreatId int unsigned not null auto_increment, 
	syslogId int unsigned,
	created timestamp not null default current_timestamp,
	owner_id int unsigned null,
	unit_id int unsigned null,
	confirmed_unit_id int unsigned null,
    is_attack smallint unsigned null,
    action char(32),
	src_ip int unsigned not null, 
	src_port smallint unsigned not null,
	dst_ip int unsigned not null, 
	dst_port int unsigned not null,
	protocol varchar(16),
	device varchar(128),
	botnetId int unsigned null,
	severity int unsigned null, 
	handled bit(1),
	primary key(syslogThreatId),
	key idx_syslogthreat_pending (handled, syslogThreatId)
);
update setup set dbVersion = 56;

#version 57 (260413)
alter table syslogThreat add service enum ('iptables','cisco','fortinet','palo_alto','cowrie','ssh','ddos','firewall','honeypot','web-service','login_attempt','db','other');
alter table syslogThreat add description varchar(255);
alter table syslogThreat add count integer not null default 1;
update setup set dbVersion = 57;

#version 58 (260414)
CREATE TABLE dhcpEvent (
    dhcpEventId BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    seenAt DATETIME(6) NOT NULL,
    interfaceName VARCHAR(64) NOT NULL,
    srcIp INT UNSIGNED NULL,
    dstIp INT UNSIGNED NULL,
    clientMac VARCHAR(17) NOT NULL,
    yourIp INT UNSIGNED NULL,
    hostname VARCHAR(255) NULL,
    vendorClass VARCHAR(255) NULL,
    dhcpMessageType TINYINT UNSIGNED NULL,  
    rawLine TEXT NULL,
	handled bit(1) not null default b'0',
    PRIMARY KEY (dhcpEventId),
    KEY idx_seenAt (seenAt),
    KEY idx_clientMac (clientMac),
    KEY idx_yourIp (yourIp),
    KEY idx_srcIp (srcIp)
);

CREATE TABLE dhcpClientState (
    dhcpClientStateId BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    clientMac VARCHAR(17) NOT NULL,
    currentIp INT UNSIGNED NULL,
    hostname VARCHAR(255) NULL,
    vendorClass VARCHAR(255) NULL,
    firstSeen DATETIME(6) NULL,
    lastSeen DATETIME(6) NULL,
    eventCount INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (dhcpClientStateId),
    UNIQUE KEY uq_clientMac (clientMac),
    KEY idx_currentIp (currentIp),
    KEY idx_lastSeen (lastSeen)
);

update setup set dbVersion = 58;

#version 59 (260415)
alter table dhcpEvent add unitId int unsigned null;
update setup set dbVersion = 59;

#version 60 (260509)
alter table user add isAdmin bit(1) not null default b'0' after verified; 
update setup set dbVersion = 60;

#version 61 (260512)
alter table traffic add lastSeen timestamp null;
update setup set dbVersion = 61;

#version 62 (260515)
alter table partnerRouter add statusOk bit(1) not null default b'0' after handled;
alter table partnerRouter add status varchar(255) not null default "" after statusOk;
ALTER TABLE traffic ADD COLUMN tag int unsigned null;
update setup set dbVersion = 62;

#version 63 (260518)
alter table setup add requireRegistration bit(1) not null default b'0' after hotspot;
alter table setup add selfRegistration bit(1) not null default b'1' after requireRegistration;
update setup set dbVersion = 63;

#version 64 (260519)
alter table syslog add lastSeen timestamp null;
alter table syslogThreat add lastSeen timestamp null;
update setup set dbVersion = 64;

#version 65 (260521)
alter table partnerRouter add showToAdminsOnly bit(1) not null default b'0' after statusOk;
alter table user add lastLogin timestamp null;
alter table user add loginFailsSinceSuccess int unsigned not null default 0;
alter table user add lastLoginIp int unsigned null;
alter table user add loginFailReportedTime timestamp null;
update setup set dbVersion = 65;

#version 66 (260522)
alter table hackReport add count int unsigned not null default 0;
alter table hackReport add why varchar(255);
alter table syslog add count int unsigned not null default 0;
update setup set dbVersion = 66;

#version 67 (260610)
alter table syslogThreat add handling varchar(255);
alter table setup add systemMessage varchar(255);
update setup set dbVersion = 67;

#version 68 (260610)
alter table internalInfections add why varchar(255);
update setup set dbVersion = 68;

#version 69 (260610)
create table dmesg (
    dmesgId BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    created timestamp not null default current_timestamp,
    txt varchar(255),
    primary key(dmesgId)
);
update setup set dbVersion = 69;

#version 70 (260629)
alter table setup add doingNAT bit(1) not NULL default b'0' after statusIntervalSec;
update setup set dbVersion = 70;

#version 71 (260703)
alter table syslog modify count int unsigned not null default 1;
alter table setup add isDbServer bit(1) not NULL default b'0' after statusIntervalSec;
update setup set dbVersion = 71;

#version 72 (260708)
alter table setup add blockSshThreshold tinyint not null default 0 after blockIncomingTaggedTrafficThreshold;
update setup set dbVersion = 72;

#version 73 (260721)
alter table setup modify networkStatus text;
alter table partnerRouter modify status text;
create table logTotals (
	ip int unsigned not null,
	last_seen timestamp null,
	iptables_last_hour int unsigned null,
	iptables_last_day int unsigned null,
	iptables_last_week int unsigned null,
	iptables_last_month int unsigned null,
	ssh_last_hour int unsigned null,
	ssh_last_day int unsigned null,
	ssh_last_week int unsigned null,
	ssh_last_month int unsigned null,
	untagged_rejects_last_hour int unsigned null,
	untagged_rejects_last_day int unsigned null,
	untagged_rejects_last_week int unsigned null,
	untagged_rejects_last_month int unsigned null,
	primary key(ip)
);
create table partnerRouterStatusLog (
	ip int unsigned not null,
	created timestamp not null default current_timestamp,
	status text null,
	primary key(ip, created)
);
update setup set dbVersion = 73;

#version 74 (260721)
alter table setup add systemErrorSet timestamp null;
alter table setup add systemErrorSeverity tinyint unsigned;
alter table setup add systemError varchar(255);
update setup set dbVersion = 74;

#version 75 (260730)
alter table setup add iptablesAllowPing bit(1) not null default b'1' after doOther;
alter table setup add iptablesAllowSsh bit(1) not null default b'1' after doOther;
alter table setup add sshPort tinyint not null default 0 after doOther;
alter table setup add whoMaySsh int unsigned default 0 after doOther;
alter table setup add iptablesSetupChanged bit(1) not null default b'0' after doOther;
alter table setup add aiAssessment text;
alter table setup add aiAssessmentTime timestamp null;
update setup set dbVersion = 75;

#version 76 (260810)
alter table hackReport add hrCategory enum ('login_fail','tagged_traffic','from_dbserver', 'from_partner', 'ssh_fail', 'ssh_when_blocked', 'iptables', 'attack_severity_1', 'attack_severity_3', 'attack_severity_7', 'other','demo');
alter table syslog add handled bit(1) not null default b'0';
ALTER TABLE partnerRouterStatusLog MODIFY created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP;
update setup set dbVersion = 76;

#version 77 (260811)
alter table pendingWget modify reply text;
update setup set dbVersion = 77;

#version 78 (260811)
alter table pendingWget modify reply text;
update setup set dbVersion = 78;

#version 79 (260811)
alter table assistanceRequest add sentPartners bit(1) not null default b'0' after handled;
update setup set dbVersion = 79;

#version 80 (260813)
create table aiResponse (
    aiResponseId BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	created timestamp not null default current_timestamp,
	seconds int null,
	response text null,
	primary key (aiResponseId)
);
update setup set dbVersion = 80;

#version 81 (260816)
alter table hackReport add ownerConfirmedTime timestamp null after remoteUnitId;
update setup set dbVersion = 81;

#version 82 (260818)
create table managerRequest (
	managerRequestId int unsigned not null auto_increment,
	created timestamp not null default current_timestamp,
	email varchar(255) not null,
	requestTokenHash char(64) not null,
	credentialPlain varchar(128) null,
	credentialHash char(64) null,
	credentialCreatedTime timestamp null,
	credentialClaimedTime timestamp null,
	emailVerifyTokenPlain varchar(128) null,
	emailVerifyTokenHash char(64) null,
	emailSentTime timestamp null,
	emailVerifiedTime timestamp null,
	gatewayApprovedTime timestamp null,
	approvedByUserId int unsigned null,
	rejectedTime timestamp null,
	active bit(1) not null default b'0',
	lastUsedTime timestamp null,
	expires timestamp null,
	primary key(managerRequestId),
	key idx_manager_email(email),
	key idx_manager_credential(credentialHash),
	key idx_manager_email_token(emailVerifyTokenHash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
update setup set dbVersion = 82;

#version 83 (260820)
#Assistance delivery is acknowledged only when the remote endpoint replies exactly "ok".
#For AssistanceRequest queue rows, keep failed HTTP/application replies unhandled so
#the existing sendPendingWgets() loop retries them instead of losing the request.
CREATE TRIGGER pendingWget_assistance_retry BEFORE UPDATE ON pendingWget FOR EACH ROW SET NEW.handled = IF(NEW.category = 'AssistanceRequest' AND NEW.reply IS NOT NULL AND TRIM(NEW.reply) <> 'ok', NULL, NEW.handled);
update setup set dbVersion = 83;

#version 84 (260902)
#Keep unauthenticated ELABORATED_THREAT_INFO evidence distinct from trusted
#partner reports so degraded-mode policies can assess it without granting trust.
alter table hackReport modify hrCategory enum ('login_fail','tagged_traffic','from_dbserver', 'from_partner', 'ssh_fail', 'ssh_when_blocked', 'iptables', 'attack_severity_1', 'attack_severity_3', 'attack_severity_7', 'unverified_threat_info', 'other','demo');
update setup set dbVersion = 84;

#version 85 (260909)
#DB-authoritative SSH demo nodes, configurations, concurrent sessions and event trail.
create table demoSshNodeB (
	demoSshNodeBId int unsigned not null auto_increment,
	name varchar(128) not null,
	ip int unsigned not null,
	port smallint unsigned not null,
	sensorTokenHash char(64) not null,
	username varchar(16) null,
	passwordPlain varchar(32) null,
	passwordHash char(64) null,
	credentialGeneration int unsigned not null default 0,
	credentialCreated timestamp null,
	active bit(1) not null default b'1',
	created timestamp not null default current_timestamp,
	primary key(demoSshNodeBId),
	unique key uq_demoSshNodeB_endpoint(ip,port)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
create table demoSshSetup (
	demoSshSetupId int unsigned not null auto_increment,
	name varchar(128) not null,
	nodeAIp int unsigned not null,
	nodeAPort smallint unsigned not null default 22,
	demoSshNodeBId int unsigned not null,
	challengeTtlSeconds smallint unsigned not null default 1800,
	active bit(1) not null default b'1',
	created timestamp not null default current_timestamp,
	primary key(demoSshSetupId),
	key idx_demoSshSetup_nodes(nodeAIp,demoSshNodeBId,active),
	constraint fk_demoSshSetup_nodeB foreign key(demoSshNodeBId) references demoSshNodeB(demoSshNodeBId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
create table demoSshSession (
	demoSshSessionId bigint unsigned not null auto_increment,
	demoSshSetupId int unsigned not null,
	demoSshNodeBId int unsigned not null,
	sourceIp int unsigned not null,
	unitId int unsigned null,
	nodeBSourcePort smallint unsigned null,
	credentialGeneration int unsigned not null,
	accessTokenHash char(64) not null,
	state enum('created','awaiting_node_a','demo_infected','awaiting_node_b','cleared','owner_clear_required','expired','cancelled','real_infection_detected') not null default 'awaiting_node_a',
	attempts tinyint unsigned not null default 0,
	nodeAEvidenceId int unsigned null,
	nodeBEvidenceId int unsigned null,
	created timestamp not null default current_timestamp,
	expires timestamp not null,
	completed timestamp null,
	lastSeen timestamp not null default current_timestamp,
	primary key(demoSshSessionId),
	key idx_demoSshSession_source(sourceIp,state,expires),
	key idx_demoSshSession_access(accessTokenHash),
	key idx_demoSshSession_unit(unitId,state,expires),
	constraint fk_demoSshSession_setup foreign key(demoSshSetupId) references demoSshSetup(demoSshSetupId),
	constraint fk_demoSshSession_nodeB foreign key(demoSshNodeBId) references demoSshNodeB(demoSshNodeBId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
create table demoSshEvent (
	demoSshEventId bigint unsigned not null auto_increment,
	demoSshSessionId bigint unsigned not null,
	created timestamp not null default current_timestamp,
	eventType enum('created','node_a_observed','node_b_attempt','cleared','rejected','expired','cancelled','real_infection') not null,
	nodeIp int unsigned null,
	sourceIp int unsigned null,
	syslogThreatId int unsigned null,
	details varchar(255) null,
	primary key(demoSshEventId),
	key idx_demoSshEvent_session(demoSshSessionId,created),
	constraint fk_demoSshEvent_session foreign key(demoSshSessionId) references demoSshSession(demoSshSessionId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
create table demoSshAttempt (
	demoSshAttemptId bigint unsigned not null auto_increment,
	demoSshNodeBId int unsigned not null,
	demoSshSessionId bigint unsigned null,
	created timestamp not null default current_timestamp,
	sourceIp int unsigned not null,
	sourcePort smallint unsigned not null,
	destinationPort smallint unsigned not null,
	unitId int unsigned null,
	credentialGeneration int unsigned not null,
	credentialValid bit(1) not null default b'0',
	correlation enum('unit','single_source','pending','none') not null default 'pending',
	primary key(demoSshAttemptId),
	key idx_demoSshAttempt_tuple(sourceIp,sourcePort,destinationPort,created),
	key idx_demoSshAttempt_session(demoSshSessionId),
	constraint fk_demoSshAttempt_nodeB foreign key(demoSshNodeBId) references demoSshNodeB(demoSshNodeBId),
	constraint fk_demoSshAttempt_session foreign key(demoSshSessionId) references demoSshSession(demoSshSessionId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
alter table syslogThreat add demoSshSessionId bigint unsigned null;
alter table syslogThreat add key idx_syslogThreat_demoSshSession(demoSshSessionId);
update setup set dbVersion = 85;

#version 86 (260910)
#Demo 2 is taught step-by-step and may be run by a whole class concurrently.
#Raise the standard session window from three minutes to thirty minutes.
alter table demoSshSetup modify challengeTtlSeconds smallint unsigned not null default 1800;
update demoSshSetup set challengeTtlSeconds = 1800 where challengeTtlSeconds = 180;
update setup set dbVersion = 86;

#version 87 (260911)
#Demo 4: route tagged traffic for registered partner destinations through a
#TaraSec/NetBird next hop. NULL means normal public routing only.
alter table partnerRouter add taggedTrafficRoute int unsigned null after nettmask;
alter table partnerRouter add taggedTrafficRouteUpdated timestamp null after taggedTrafficRoute;
update setup set dbVersion = 87;

#version 88 (260914)
#Accept successful assistance acknowledgements even when a legacy PHP include
#wraps the exact "ok" response in CR/LF/tab whitespace.
DROP TRIGGER IF EXISTS pendingWget_assistance_retry;
CREATE TRIGGER pendingWget_assistance_retry BEFORE UPDATE ON pendingWget FOR EACH ROW SET NEW.handled = IF(NEW.category = 'AssistanceRequest' AND NEW.reply IS NOT NULL AND TRIM(REPLACE(REPLACE(REPLACE(NEW.reply, CHAR(13), ''), CHAR(10), ''), CHAR(9), '')) <> 'ok', NULL, NEW.handled);
update setup set dbVersion = 88;

#version 89 (260915)
#The per-packet traffic lookup matches a complete network tuple and then selects
#the newest row. Without this index MariaDB scans and sorts the traffic table.
alter table traffic add index idx_traffic_flow_latest (ipFrom, portFrom, ipTo, portTo, trafficId);
update setup set dbVersion = 89;

#version 90 (260917)
#The five-second workers query pending work repeatedly. Index the pending-state
#columns first so idle nodes do not scan complete historical tables.
alter table traffic add index if not exists idx_traffic_whois_pending (whoIsId, isLan, trafficId);
alter table assistanceRequest add index if not exists idx_assistance_outbound (sentPartners, requestId);
alter table assistanceRequest add index if not exists idx_assistance_changed (handled, ip, port);
alter table assistanceRequest add index if not exists idx_assistance_endpoint (ip, port, requestId);
alter table hackReport add index if not exists idx_hackreport_pending (handledTime, created, reportId);
update setup set dbVersion = 90;

#version 91 (260919)
#Per-gateway demo selection. This chooses what the app presents; it does not
#restrict the gateway's normal LAN-to-NetBird connectivity.
create table if not exists gatewayDemoConfiguration (
	gatewayIp int unsigned not null,
	gatewayName varchar(120) not null default '',
	demo1ReceiverIp int unsigned null,
	demo1ReceiverName varchar(120) not null default '',
	demoSshSetupId int unsigned null,
	demo4RouterId int null,
	organisationLabel varchar(120) not null default '',
	updated timestamp not null default current_timestamp on update current_timestamp,
	primary key(gatewayIp),
	constraint fk_gatewayDemoConfiguration_ssh foreign key(demoSshSetupId) references demoSshSetup(demoSshSetupId),
	constraint fk_gatewayDemoConfiguration_demo4 foreign key(demo4RouterId) references partnerRouter(routerId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
create table if not exists demo4GatewayState (
	gatewayIp int unsigned not null,
	routerId int not null,
	state enum('configured','applied','error') not null default 'configured',
	message varchar(255) not null default '',
	reported timestamp not null default current_timestamp on update current_timestamp,
	primary key(gatewayIp,routerId),
	constraint fk_demo4GatewayState_router foreign key(routerId) references partnerRouter(routerId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
update setup set dbVersion = 91;

#version 92 (260919)
#Status reporting must not scan the complete traffic history once per minute.
#These indexes support the separate lastSeen and created five-minute windows.
alter table traffic add index if not exists idx_traffic_active_lastseen (lastSeen, ipFrom);
alter table traffic add index if not exists idx_traffic_active_created (created, ipFrom);
update setup set dbVersion = 92;

#version 93 (260919)
#The five-second syslog worker must find pending records without scanning the
#complete historical threat table on every idle iteration.
alter table syslogThreat add index if not exists idx_syslogthreat_pending (handled, syslogThreatId);
update setup set dbVersion = 93;

#version 94 (260919)
#Create Demo 3 tables on nodes that did not separately install its schema.
#Keep existing installations and apply the follow-up columns to older tables.
CREATE TABLE IF NOT EXISTS demoAssistanceSession (
    sessionId INT UNSIGNED NOT NULL AUTO_INCREMENT,
    name VARCHAR(120) NOT NULL DEFAULT 'Community infection exercise',
    threshold TINYINT UNSIGNED NOT NULL DEFAULT 7,
    state ENUM('setup','active','contained','releasing','closed') NOT NULL DEFAULT 'setup',
    controllerToken CHAR(64) NOT NULL,
    targetIp VARCHAR(45) NOT NULL,
    visibility ENUM('public','group') NOT NULL DEFAULT 'public',
    groupLabel VARCHAR(120) NOT NULL DEFAULT '',
    joinCodeHash CHAR(64) NULL,
    containmentSeconds SMALLINT UNSIGNED NOT NULL DEFAULT 120,
    assistanceRequestId INT UNSIGNED NULL,
    releaseRequestId INT UNSIGNED NULL,
    startsAt DATETIME NULL,
    blockAt DATETIME NULL,
    assistanceIssuedAt DATETIME NULL,
    releaseAt DATETIME NULL,
    closedAt DATETIME NULL,
    createdAt TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updatedAt TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (sessionId),
    UNIQUE KEY uq_demo_assistance_controller (controllerToken),
    KEY ix_demo_assistance_state (state, sessionId),
    KEY ix_demo_assistance_visibility (visibility, state, sessionId),
    KEY ix_demo_assistance_block (state, blockAt),
    KEY ix_demo_assistance_release (state, releaseAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS demoAssistanceParticipant (
    participantId INT UNSIGNED NOT NULL AUTO_INCREMENT,
    sessionId INT UNSIGNED NOT NULL,
    participantToken CHAR(64) NOT NULL,
    nickname VARCHAR(80) NOT NULL DEFAULT '',
    observedIp VARCHAR(45) NOT NULL,
    severity TINYINT UNSIGNED NULL DEFAULT NULL,
    decision ENUM('pending','connected','silent','recovered','left') NOT NULL DEFAULT 'pending',
    joinedAt TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lastSeenAt DATETIME NULL,
    firstSilentAt DATETIME NULL,
    recoveredAt DATETIME NULL,
    leftAt DATETIME NULL,
    updatedAt TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (participantId),
    UNIQUE KEY uq_demo_assistance_participant_token (participantToken),
    KEY ix_demo_assistance_session (sessionId, participantId),
    KEY ix_demo_assistance_seen (sessionId, lastSeenAt),
    CONSTRAINT fk_demo_assistance_participant_session
        FOREIGN KEY (sessionId) REFERENCES demoAssistanceSession(sessionId)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
ALTER TABLE demoAssistanceSession
    ADD COLUMN IF NOT EXISTS visibility ENUM('public','group') NOT NULL DEFAULT 'public' AFTER targetIp,
    ADD COLUMN IF NOT EXISTS groupLabel VARCHAR(120) NOT NULL DEFAULT '' AFTER visibility,
    ADD COLUMN IF NOT EXISTS joinCodeHash CHAR(64) NULL AFTER groupLabel,
    ADD INDEX IF NOT EXISTS ix_demo_assistance_visibility (visibility,state,sessionId);
alter table demoAssistanceParticipant modify decision enum('pending','connected','silent','recovered','left') not null default 'pending';
alter table demoAssistanceParticipant add column if not exists leftAt datetime null after recoveredAt;
update setup set dbVersion = 94;

#version 95 (260919)
#Demo 3 uses a per-session category (demo3_<sessionId>) so start/release
#requests remain correlated. The legacy ENUM rejected those values and caused
#appDemoAssistance.php to return demo_assistance_unavailable when containment began.
alter table assistanceRequest modify category varchar(64) null;
update setup set dbVersion = 95;

#version 96 (260919)
#A newly joined Demo 3 participant has not selected CLEAN or INFECTED yet.
#NULL severity preserves that distinction; an explicit CLEAN selection stores 0.
alter table demoAssistanceParticipant modify severity tinyint unsigned null default null;
update setup set dbVersion = 96;

#version 97 (260922)
#Demo-owned assistance requests are explicitly marked so a new Demo 3 can
#remove stale demo requests without touching real production assistance.
alter table assistanceRequest add column if not exists isDemo bit(1) not null default b'0' after sentPartners;
update assistanceRequest set isDemo=b'1' where category like 'demo3\\_%';
update setup set dbVersion = 97;

#version 98 (260923)
#Demo 4 sessions tie gateway-confirmed status to website observations.
#Session evidence expires after 30 minutes.
CREATE TABLE IF NOT EXISTS demo4Session (
    sessionId CHAR(32) NOT NULL,
    tokenHash CHAR(64) NOT NULL,
    gatewayIp INT UNSIGNED NOT NULL,
    routerId INT NOT NULL,
    destinationIp INT UNSIGNED NOT NULL,
    relayIp INT UNSIGNED NOT NULL,
    createdAt TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expiresAt DATETIME NOT NULL,
    cleanGatewayAt DATETIME NULL,
    infectedGatewayAt DATETIME NULL,
    cleanWebsiteIp INT UNSIGNED NULL,
    cleanWebsiteAt DATETIME NULL,
    infectedWebsiteIp INT UNSIGNED NULL,
    infectedWebsiteAt DATETIME NULL,
    PRIMARY KEY (sessionId),
    KEY idx_demo4_session_expiry (expiresAt),
    KEY idx_demo4_session_gateway (gatewayIp, createdAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
update setup set dbVersion = 98;

#version 99 (261012)
#Demo 2: gateway-verified unit identity for simultaneous NAT participants.
ALTER TABLE demoSshSession ADD COLUMN IF NOT EXISTS gatewayVerified BIT(1) NOT NULL DEFAULT b'0';
CREATE TABLE IF NOT EXISTS demoSshIdentityProof (
    tokenHash CHAR(64) NOT NULL PRIMARY KEY,
    unitId INT UNSIGNED NOT NULL,
    clientIp INT UNSIGNED NOT NULL,
    expires DATETIME NOT NULL,
    KEY idx_demoSshIdentityProof_expiry (expires)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 99;

#version 100 (261013)
CREATE TABLE IF NOT EXISTS issue (
    issueId BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    nodeIp INT UNSIGNED NOT NULL,
    issueKey VARCHAR(255) NOT NULL,
    discoveredAt DOUBLE NOT NULL,
    lastSeenAt DOUBLE NOT NULL,
    checkedAt DOUBLE NOT NULL,
    description TEXT NOT NULL,
    status VARCHAR(32) NOT NULL,
    commands TEXT NULL,
    verification VARCHAR(64) NOT NULL,
    blocker TEXT NULL,
    nextActionAt DOUBLE NULL,
    solvedAt DOUBLE NULL,
    UNIQUE KEY idx_issue_node_key (nodeIp, issueKey),
    KEY idx_issue_pending (status, nextActionAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS issueReport (
    reportId BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    issueId BIGINT UNSIGNED NOT NULL,
    eventId CHAR(64) NOT NULL,
    reportedAt DOUBLE NOT NULL,
    kind VARCHAR(32) NOT NULL,
    detail TEXT NOT NULL,
    UNIQUE KEY idx_issue_report_event (issueId, eventId),
    KEY idx_issue_report_history (issueId, reportedAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 100;

#version 101 (261130)
# Operations command approvals: command list and asks (docs/OPERATIONS_COMMAND_APPROVALS.md).
CREATE TABLE IF NOT EXISTS operationsCommand (
    ruleKey CHAR(64) NOT NULL PRIMARY KEY,
    argvTemplate TEXT NOT NULL,
    params TEXT NOT NULL,
    flag ENUM('always_run','always_ask','never') NOT NULL DEFAULT 'always_ask',
    source VARCHAR(16) NOT NULL,
    firstSeen DOUBLE NOT NULL,
    lastProposed DOUBLE NULL,
    timesProposed INT UNSIGNED NOT NULL DEFAULT 0,
    timesRun INT UNSIGNED NOT NULL DEFAULT 0,
    flagChangedBy VARCHAR(255) NULL,
    flagChangedVia VARCHAR(32) NULL,
    flagChangedAt DOUBLE NULL,
    KEY idx_operations_command_flag (flag)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS operationsCommandAsk (
    askId CHAR(36) NOT NULL PRIMARY KEY,
    ruleKey CHAR(64) NOT NULL,
    argv TEXT NOT NULL,
    argvSha256 CHAR(64) NOT NULL,
    issueKey VARCHAR(255) NULL,
    approverRole ENUM('ai','soc','operator') NOT NULL,
    allowedChoices TEXT NOT NULL,
    reason TEXT NOT NULL,
    expectedResult TEXT NOT NULL,
    recoveryPlan TEXT NOT NULL,
    createdAt DOUBLE NOT NULL,
    deadline DOUBLE NOT NULL,
    decision ENUM('pending','no','run','always_ask','always_run','never','expired','rejected') NOT NULL DEFAULT 'pending',
    decidedBy VARCHAR(255) NULL,
    decidedVia VARCHAR(32) NULL,
    decidedAt DOUBLE NULL,
    outcome VARCHAR(64) NULL,
    exitCode INT NULL,
    consumedAt DOUBLE NULL,
    KEY idx_operations_ask_pending (decision, deadline),
    KEY idx_operations_ask_created (createdAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 101;

#version 102 (261203)
# Demo 4 bulk traffic assessment readiness.
CREATE TABLE IF NOT EXISTS demo4BulkAssessment (
  unitId INT NOT NULL,
  sourceIp INT UNSIGNED NOT NULL,
  serverName VARCHAR(128) NOT NULL,
  assessmentVersion INT UNSIGNED NOT NULL,
  observedStart DATETIME NOT NULL,
  observedEnd DATETIME NOT NULL,
  totalBytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  flowCount BIGINT UNSIGNED NOT NULL DEFAULT 0,
  candidateJson JSON NOT NULL,
  policyHash CHAR(64) NOT NULL,
  policyState ENUM('observed','approved','expired','rejected') NOT NULL DEFAULT 'observed',
  vpnReady TINYINT(1) NOT NULL DEFAULT 0,
  failClosedReady TINYINT(1) NOT NULL DEFAULT 0,
  controlReady TINYINT(1) NOT NULL DEFAULT 0,
  assessedAt TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  approvedAt DATETIME NULL,
  PRIMARY KEY (unitId),
  KEY demo4_bulk_assessed_at (assessedAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 102;

#version 103 (261204)
# Category of the address range a partner router is registered with.
# public: the Internet-facing addresses of the partner.
# administrative: used to talk to other routers, AI, DB servers and more,
# for example the NetBird address of a hotspot. Prefer administrative, then public.
ALTER TABLE partnerRouter ADD COLUMN ipCategory ENUM('public','administrative') NOT NULL DEFAULT 'public' AFTER nettmask;
UPDATE setup SET dbVersion = 103;

#version 104 (261205)
# Point client units at the central database over NetBird.
UPDATE setup SET globalDb1ip = INET_ATON('100.68.126.0')
WHERE isGlobalDbServer = b'0';
UPDATE setup SET dbVersion = 104;

#version 105 (261205)
# Keep the node's NetBird management identity separate from its Internet route.
ALTER TABLE setup ADD COLUMN publicIP int(10) unsigned DEFAULT NULL AFTER adminIP;
UPDATE setup SET publicIP = adminIP WHERE publicIP IS NULL AND adminIP IS NOT NULL;
UPDATE setup SET dbVersion = 105;

#version 106 (261211)
# Change the default only. Existing hotspot installations retain their role.
ALTER TABLE setup ALTER COLUMN hotspot SET DEFAULT b'0';
UPDATE setup SET dbVersion = 106;

#version 107 (261212)
# The 7-day expiry only limits how long a manager request may stay pending.
# Once a request is email-verified, gateway-approved and credentialled, the
# grant lasts until revoked. Clear the leftover expiry on completed grants.
UPDATE managerRequest SET expires = NULL
WHERE emailVerifiedTime IS NOT NULL AND gatewayApprovedTime IS NOT NULL
  AND credentialHash IS NOT NULL AND rejectedTime IS NULL;
UPDATE setup SET dbVersion = 107;

#version 108 (261214)
# One hack report per incident: a repeat from the same reporter about the same
# source and category refreshes lastSeen on the existing report (report.php and
# taralink insertHackReport). This index keeps that lookup off a full scan.
CREATE INDEX idx_hackreport_incident ON hackReport (ip, sentByIp, hrCategory, lastSeen);
UPDATE setup SET dbVersion = 108;

#version 109 (261215)
# Status-log archive and retention select old rows by created. Without this
# index each batch scans the whole partnerRouterStatusLog table.
CREATE INDEX idx_statuslog_created ON partnerRouterStatusLog (created, ip);
UPDATE setup SET dbVersion = 109;

#version 110 (261215)
# Keep DHCP and authenticated hotspot clients classified in the canonical
# client inventory. VPN routers remain in partnerRouter.
ALTER TABLE unit
  ADD COLUMN unitType varchar(24) NOT NULL DEFAULT 'network_unit' AFTER lastSeen;
UPDATE unit SET unitType=IF(mac IS NULL, 'network_unit', 'dhcp_client');
UPDATE setup SET dbVersion = 110;

#version 111 (261218)
# Consent-based app bot presence and traceable, command-free polling.
CREATE TABLE appBot (
  botId CHAR(36) NOT NULL,
  tokenHash BINARY(32) NOT NULL,
  active BIT(1) NOT NULL DEFAULT b'0',
  activatedAt DATETIME NULL,
  deactivatedAt DATETIME NULL,
  lastSeen DATETIME NULL,
  requestCount INT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (botId),
  KEY appBot_active_seen (active, lastSeen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE appBotRequest (
  requestId CHAR(36) NOT NULL,
  botId CHAR(36) NOT NULL,
  action ENUM('activate','poll','deactivate') NOT NULL,
  sourceIp VARCHAR(45) NOT NULL,
  taggingStatus ENUM('tagged','untagged','unknown') NOT NULL DEFAULT 'unknown',
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (requestId),
  KEY appBotRequest_bot_created (botId, created),
  CONSTRAINT appBotRequest_bot_fk FOREIGN KEY (botId) REFERENCES appBot(botId) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 111;

#version 112 (261218)
# Let phone test bots choose a display name for the CCC panel.
ALTER TABLE appBot ADD COLUMN nickname varchar(40) NOT NULL DEFAULT '' AFTER botId;
UPDATE setup SET dbVersion = 112;

#version 113 (261218)
# Queue and audit CCC-issued requests to clear only this bot's local demo tag.
ALTER TABLE appBotRequest MODIFY action ENUM('activate','poll','deactivate','ack');
CREATE TABLE IF NOT EXISTS appBotCommand (
  commandId CHAR(36) NOT NULL,
  botId CHAR(36) NOT NULL,
  requestedByUserId INT(10) NOT NULL,
  state ENUM('pending','delivered','applied','failed','expired') NOT NULL DEFAULT 'pending',
  result VARCHAR(120) NOT NULL DEFAULT '',
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  deliveredAt DATETIME NULL,
  completedAt DATETIME NULL,
  expiresAt DATETIME NOT NULL,
  PRIMARY KEY (commandId),
  KEY appBotCommand_bot_state (botId,state,created),
  CONSTRAINT appBotCommand_bot_fk FOREIGN KEY (botId) REFERENCES appBot(botId) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 113;

#******** NEXT TIME ALSO add *****
#version 114 (261218)
# One-shot, operator-approved connectivity probes for a bounded pentest campaign.
ALTER TABLE appBotRequest ADD COLUMN gatewayTaggingStatus ENUM('tagged','untagged','unknown') NOT NULL DEFAULT 'unknown' AFTER taggingStatus;
ALTER TABLE appBotRequest ADD COLUMN gatewayReportSource ENUM('phone','simulator','unknown') NOT NULL DEFAULT 'unknown' AFTER gatewayTaggingStatus;
ALTER TABLE appBotRequest ADD COLUMN gatewayAddress VARCHAR(45) NOT NULL DEFAULT '' AFTER gatewayReportSource;
ALTER TABLE appBotRequest ADD COLUMN gatewayClientIp VARCHAR(45) NOT NULL DEFAULT '' AFTER gatewayAddress;
CREATE TABLE IF NOT EXISTS appBotCampaign (
  campaignId CHAR(36) NOT NULL,
  issueUrl VARCHAR(255) NOT NULL,
  targetIp VARCHAR(15) NOT NULL,
  targetPort SMALLINT UNSIGNED NOT NULL,
  state ENUM('queued','running','completed','stopped','expired') NOT NULL DEFAULT 'queued',
  stopReason VARCHAR(120) NOT NULL DEFAULT '',
  requestedByUserId INT(10) NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expiresAt DATETIME NOT NULL,
  completedAt DATETIME NULL,
  PRIMARY KEY (campaignId),
  KEY appBotCampaign_target_created (targetIp,targetPort,created),
  KEY appBotCampaign_state_expiry (state,expiresAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS appBotCampaignParticipant (
  campaignId CHAR(36) NOT NULL,
  botId CHAR(36) NOT NULL,
  participantOrder TINYINT UNSIGNED NOT NULL,
  state ENUM('queued','running','completed','stopped','withheld') NOT NULL DEFAULT 'queued',
  result VARCHAR(120) NOT NULL DEFAULT '',
  commandId CHAR(36) NULL,
  startedAt DATETIME NULL,
  completedAt DATETIME NULL,
  PRIMARY KEY (campaignId,botId),
  UNIQUE KEY appBotCampaignParticipant_order (campaignId,participantOrder),
  CONSTRAINT appBotCampaignParticipant_campaign_fk FOREIGN KEY (campaignId) REFERENCES appBotCampaign(campaignId) ON DELETE CASCADE,
  CONSTRAINT appBotCampaignParticipant_bot_fk FOREIGN KEY (botId) REFERENCES appBot(botId) ON DELETE CASCADE,
  CONSTRAINT appBotCampaignParticipant_command_fk FOREIGN KEY (commandId) REFERENCES appBotCommand(commandId) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
ALTER TABLE appBotCommand ADD COLUMN commandType ENUM('clear_demo_tag','tcp_probe') NOT NULL DEFAULT 'clear_demo_tag' AFTER botId;
ALTER TABLE appBotCommand ADD COLUMN campaignId CHAR(36) NULL AFTER commandType;
ALTER TABLE appBotCommand ADD COLUMN targetIp VARCHAR(15) NULL AFTER campaignId;
ALTER TABLE appBotCommand ADD COLUMN targetPort SMALLINT UNSIGNED NULL AFTER targetIp;
CREATE INDEX appBotCommand_campaign ON appBotCommand (campaignId, state);
ALTER TABLE appBotCommand ADD CONSTRAINT appBotCommand_campaign_fk FOREIGN KEY (campaignId) REFERENCES appBotCampaign(campaignId) ON DELETE CASCADE;
UPDATE setup SET dbVersion = 114;

CREATE TABLE IF NOT EXISTS demoDeviceSession (clientIp VARCHAR(45) PRIMARY KEY, sessionId INT UNSIGNED NOT NULL, participantId INT UNSIGNED NOT NULL, registeredAt DATETIME NOT NULL, sessionJson MEDIUMTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

#version 115 (261218)
CREATE TABLE IF NOT EXISTS simulatedBot (
  simulatedBotId INT UNSIGNED NOT NULL AUTO_INCREMENT,
  unitId INT NOT NULL,
  nickname VARCHAR(48) NOT NULL,
  enabled TINYINT UNSIGNED NOT NULL DEFAULT 1,
  scenario VARCHAR(32) NOT NULL DEFAULT 'unassigned',
  expectedSeverity TINYINT UNSIGNED NULL,
  expectedContained TINYINT UNSIGNED NULL,
  created DATETIME NOT NULL,
  lastSeen DATETIME NOT NULL,
  stopped DATETIME NULL,
  PRIMARY KEY (simulatedBotId),
  UNIQUE KEY simulatedBot_unit (unitId),
  UNIQUE KEY simulatedBot_name (nickname),
  CONSTRAINT simulatedBot_unit_fk FOREIGN KEY (unitId) REFERENCES unit(unitId) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 115;

#version 116 (261230)
# The current severity of each tagged connection. hackReport keeps one row per
# incident, so it holds only the first source port and the highest severity.
# Port 0 means every port of that address. No row means clean.
CREATE TABLE IF NOT EXISTS hackReportConnection (
  ip INT UNSIGNED NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  reportId INT UNSIGNED NOT NULL,
  severity TINYINT UNSIGNED NOT NULL,
  lastSeen DATETIME(6) NOT NULL,
  PRIMARY KEY (ip, port),
  KEY idx_hackreportconnection_report (reportId),
  KEY idx_hackreportconnection_seen (lastSeen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE setup SET dbVersion = 116;

#******** NEXT TIME ALSO add *****
#update setup set dbVersion = 117;

#NOTE! The versions (#version nn ...) are imported by the installed
#diagnostics script. Deploy misc to /root/taransvar/perl, then run:
#sudo bash -c 'cd /root/taransvar/perl && perl diagnose.pl'

//module_functions.c

#include <stdio.h>
#include <ctype.h>

void urlencode(const char *src, char *dst, size_t dstsize)
{
    const char *hex = "0123456789ABCDEF";

    while (*src && dstsize > 1)
    {
        unsigned char c = (unsigned char)*src;

        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~')
        {
            *dst++ = c;
            dstsize--;
        }
        else
        {
            if (dstsize < 4)
                break;

            *dst++ = '%';
            *dst++ = hex[c >> 4];
            *dst++ = hex[c & 0x0F];
            dstsize -= 3;
        }

        src++;
    }

    *dst = '\0';
}

void insertWarningMessage(MYSQL *conn, char *szWarning, MYSQL_BIND *lpRec); 
void insertWarningMessage(MYSQL *conn, char *szWarning, MYSQL_BIND *lpRec) 
{
	char *lpSQL = "insert into warning (warning) values (?)";
    MYSQL_STMT *stmt = mysql_stmt_init(conn);
	if (stmt == NULL) {
		printf("************ ERROR ********** Could not initialize statement\n");
        exit(1);
    }

    int status = mysql_stmt_prepare(stmt, lpSQL, strlen(lpSQL));
	test_stmt_error(stmt, status); //line which gives me the syntax error 

	status = mysql_stmt_bind_param(stmt, lpRec); //muore qui
	test_stmt_error(stmt, status);

	// Run the stored procedure
        //printf("************ Debug ********** About to execute..(status: %d)\n", status);
	status = mysql_stmt_execute(stmt);
    printf("************ Debug ********** After inserting..(status: %d)\n", status);
	mysql_stmt_close(stmt);	
}
			
void addWarningRecord_PREPARED_STATEMENT_NOT_WORKING(char *szWarning) //Now works for inserting new record but fails when fetching warningId if alread exists..
//Se addWarningRecord() below.....
{
	//First check if recently inserted..
	int status;
	MYSQL_RES *res;
	MYSQL_ROW row;
	MYSQL_RES *rs_metadata;
	MYSQL_STMT *stmt;
	MYSQL_BIND ps_params[1];
	bool bConnectedHere = false;
	MYSQL *conn = getConnection();
	
	char *lpSQL = "select warningId from warning where handled is null and lastWarned >= DATE_SUB(NOW(), INTERVAL 1 DAY) and warning = ?";
    stmt = mysql_stmt_init(conn);
	if (stmt == NULL) 
    {
		printf("************ ERROR ********** Could not initialize statement\n");
        exit(1);
    }

	//printf("************ Debug ********** About to prepare..\n");

	status = mysql_stmt_prepare(stmt, lpSQL, strlen(lpSQL));
	test_stmt_error(stmt, status); //line which gives me the syntax error 

	memset(ps_params, 0, sizeof(ps_params));
	long unsigned int length = strlen(szWarning);

	ps_params[0].buffer_type = MYSQL_TYPE_VAR_STRING;
	ps_params[0].buffer = szWarning;   
	ps_params[0].buffer_length = strlen(szWarning);
	ps_params[0].length = &length;//strlen(szWarning); 
	ps_params[0].is_unsigned = 0;
	ps_params[0].is_null = 0;

	// bind parameters
        //printf("************ Debug ********** About to bind params.. (status: %d)\n", status);
	status = mysql_stmt_bind_param(stmt, ps_params); //muore qui
	test_stmt_error(stmt, status);

	// Run the stored procedure
        //printf("************ Debug ********** About to execute..(status: %d)\n", status);
	status = mysql_stmt_execute(stmt);
	printf("************ Debug ********** After execute..(status: %d)\n", status);
	test_stmt_error(stmt, status);
	MYSQL_BIND rec;
	unsigned int nWarningId;
	
	char cBuf[200];
	rec.buffer_type = MYSQL_TYPE_LONG;//MYSQL_TYPE_VAR_STRING;
    rec.buffer = (char*) &nWarningId;   
	rec.buffer_length = sizeof(unsigned int);
	rec.length = 0; //int-field;
	rec.is_unsigned = 1;
	rec.is_null = 0;

	printf("************ Debug ********** About to bind result..(status: %d)\n", status);
	
	if (!mysql_stmt_bind_result(stmt, &rec))
	{
        printf("************ Debug ********** About to fetch..\n");
		status = mysql_stmt_fetch(stmt);  //NOTE ! This succeeds if there's no hit but makes the program abort if there's record...
        printf("************ Debug ********** Fetched..(status: %d)\n", status);
		if (status == 1 || status == MYSQL_NO_DATA)
		{
  		    printf("\n***** Message not yet registered... \n\n");
  		    insertWarningMessage(conn, szWarning, &ps_params[0]); 
		}
		else
			printf("\n***** Message already exists with id: %u\n\n", nWarningId);
	} 
	else
		printf("\n***** Message not yet registered (bind_result failed)... \n\n");
	
	//test_stmt_error(stmt, status);
	
	
	mysql_close(conn);
	
/*
	res = conn->prepare($szSQL) or die "prepare statement failed: $dbh->errstr()";
				status = mysql_stmt_prepare(stmt, lpSql, strlen(lpSql));
			test_stmt_error(stmt, status); //line which gives me the syntax error 
	res->execute($szWarning) or die "execution failed: $sth->errstr()";
	if (my $row = $sth->fetchrow_hashref()) { 
		$szSQL = "update warning set lastWarned = now(), count = count + 1 where warningId = ?";
		$sth = $dbh->prepare($szSQL) or die "prepare statement failed: $dbh->errstr()";
		$sth->execute($row->{"warningId"}) or die "execution failed: $sth->errstr()";
	} else {
		$szSQL = "insert into warning (warning) values (?)";
		$sth = $dbh->prepare($szSQL) or die "prepare statement failed: $dbh->errstr()";
		$sth->execute($szWarning) or die "execution failed: $sth->errstr()";
	}
	*/
}

unsigned int inet__aton(char *lpIp)
{
	unsigned char ip1,ip2,ip3,ip4;
	
	int nRes = sscanf(lpIp, "%hhu.%hhu.%hhu.%hhu", &ip1,&ip2,&ip3,&ip4);

	unsigned int nIp;

	nIp = 	((unsigned int)ip1 << 24) |
            ((unsigned int)ip2 << 16) |
            ((unsigned int)ip3 <<  8) |
            (unsigned int)ip4;

	return nIp;
}

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
//#include <mysql/mysql.h>

void addWarningRecord(char *szWarning)
{
    MYSQL *conn = NULL;
    MYSQL_STMT *stmt_select = NULL;
    MYSQL_STMT *stmt_update = NULL;
    MYSQL_STMT *stmt_insert = NULL;

    MYSQL_BIND bind_param[1];
    MYSQL_BIND bind_result[1];

    char szTempMsg[1900];
    unsigned long warning_len;
    int nWarningId = 0;
    int rc;

    conn = getConnection();
    if (!conn) {
        fprintf(stderr, "**** ERROR ******* getConnection() failed\n");
        return;
    }

    /* Truncate warning if needed */
    if (!szWarning) {
        szWarning = "";
    }

    if (strlen(szWarning) >= sizeof(szTempMsg)) {
        strncpy(szTempMsg, szWarning, sizeof(szTempMsg) - 1);
        szTempMsg[sizeof(szTempMsg) - 1] = '\0';
        szWarning = szTempMsg;
    }

    warning_len = (unsigned long)strlen(szWarning);

    /*
     * 1. Find an existing matching unhandled warning from the last day
     */
    stmt_select = mysql_stmt_init(conn);
    if (!stmt_select) {
        fprintf(stderr, "**** ERROR ******* mysql_stmt_init(select) failed\n");
        goto cleanup;
    }

    {
        const char *sql_select =
            "SELECT warningId "
            "FROM warning "
            "WHERE handled IS NULL "
            "  AND lastWarned >= DATE_SUB(NOW(), INTERVAL 1 DAY) "
            "  AND warning = ?";

        rc = mysql_stmt_prepare(stmt_select, sql_select, strlen(sql_select));
        if (rc != 0) {
            fprintf(stderr, "**** ERROR ******* While preparing select: %s\n",
                    mysql_stmt_error(stmt_select));
            goto cleanup;
        }
    }

    memset(bind_param, 0, sizeof(bind_param));
    bind_param[0].buffer_type = MYSQL_TYPE_STRING;
    bind_param[0].buffer = szWarning;
    bind_param[0].buffer_length = warning_len;
    bind_param[0].length = &warning_len;

    rc = mysql_stmt_bind_param(stmt_select, bind_param);
    if (rc != 0) {
        fprintf(stderr, "**** ERROR ******* While binding select params: %s\n",
                mysql_stmt_error(stmt_select));
        goto cleanup;
    }

    rc = mysql_stmt_execute(stmt_select);
    if (rc != 0) {
        fprintf(stderr, "**** ERROR ******* While executing select: %s\n",
                mysql_stmt_error(stmt_select));
        goto cleanup;
    }

    memset(bind_result, 0, sizeof(bind_result));
    bind_result[0].buffer_type = MYSQL_TYPE_LONG;
    bind_result[0].buffer = &nWarningId;

    rc = mysql_stmt_bind_result(stmt_select, bind_result);
    if (rc != 0) {
        fprintf(stderr, "**** ERROR ******* While binding select result: %s\n",
                mysql_stmt_error(stmt_select));
        goto cleanup;
    }

    rc = mysql_stmt_fetch(stmt_select);

    if (rc == 0) {
        /*
         * 2a. Existing warning found -> update lastWarned and increment count
         */

        //Close the select statement, otherwise error when preparing the update.
        mysql_stmt_close(stmt_select);
        stmt_select = 0;

        stmt_update = mysql_stmt_init(conn);
        if (!stmt_update) {
            fprintf(stderr, "**** ERROR ******* mysql_stmt_init(update) failed\n");
            goto cleanup;
        }

        {
            const char *sql_update =
                "UPDATE warning "
                "SET lastWarned = NOW(), count = count + 1 "
                "WHERE warningId = ?";

            rc = mysql_stmt_prepare(stmt_update, sql_update, strlen(sql_update));
            if (rc != 0) {
                fprintf(stderr, "**** ERROR ******* While preparing update: %s\n..while running: %s\n", mysql_stmt_error(stmt_update), sql_update);
                goto cleanup;
            }
        }

        MYSQL_BIND update_params[1];
        memset(update_params, 0, sizeof(update_params));
        update_params[0].buffer_type = MYSQL_TYPE_LONG;
        update_params[0].buffer = &nWarningId;

        rc = mysql_stmt_bind_param(stmt_update, update_params);
        if (rc != 0) {
            fprintf(stderr, "**** ERROR ******* While binding update params: %s\n",
            mysql_stmt_error(stmt_update));
            goto cleanup;
        }

        rc = mysql_stmt_execute(stmt_update);
        if (rc != 0) {
            fprintf(stderr, "**** ERROR ******* While updating warning: %s\n",
                    mysql_stmt_error(stmt_update));
            goto cleanup;
        }
    }
    else if (rc == MYSQL_NO_DATA) {
        /*
         * 2b. No existing warning found -> insert new row
         */
        stmt_insert = mysql_stmt_init(conn);
        if (!stmt_insert) {
            fprintf(stderr, "**** ERROR ******* mysql_stmt_init(insert) failed\n");
            goto cleanup;
        }

        {
            const char *sql_insert =
                "INSERT INTO warning (warning) VALUES (?)";

            rc = mysql_stmt_prepare(stmt_insert, sql_insert, strlen(sql_insert));
            if (rc != 0) {
                fprintf(stderr, "**** ERROR ******* While preparing insert: %s\n",
                        mysql_stmt_error(stmt_insert));
                goto cleanup;
            }
        }

        MYSQL_BIND insert_params[1];
        memset(insert_params, 0, sizeof(insert_params));
        insert_params[0].buffer_type = MYSQL_TYPE_STRING;
        insert_params[0].buffer = szWarning;
        insert_params[0].buffer_length = warning_len;
        insert_params[0].length = &warning_len;

        rc = mysql_stmt_bind_param(stmt_insert, insert_params);
        if (rc != 0) {
            fprintf(stderr, "**** ERROR ******* While binding insert params: %s\n",
                    mysql_stmt_error(stmt_insert));
            goto cleanup;
        }

        rc = mysql_stmt_execute(stmt_insert);
        if (rc != 0) {
            fprintf(stderr, "**** ERROR ******* While inserting warning: %s\n",
                    mysql_stmt_error(stmt_insert));
            goto cleanup;
        }
    }
    else {
        fprintf(stderr, "**** ERROR ******* While fetching warning: %s\n",
        mysql_stmt_error(stmt_select));
        goto cleanup;
    }

cleanup:
    if (stmt_select)
        mysql_stmt_close(stmt_select);
    if (stmt_update)
        mysql_stmt_close(stmt_update);
    if (stmt_insert)
        mysql_stmt_close(stmt_insert);
    if (conn)
        mysql_close(conn);
}

/*
void addWarningRecord_before_prepared_statements(char *szWarning)
{
    MYSQL *conn;
	int status;
	//MYSQL_RES *res;
	MYSQL_ROW row;
	MYSQL_RES *rs_metadata;
	MYSQL_STMT *stmt;
	MYSQL_BIND ps_params[1];
	char szSQL[3000];
	
	conn = getConnection();

	char szTempMsg[1900];
	char szSafeString[2050];
	if (strlen(szWarning)>=1900) 
	{
	    strncpy(szTempMsg, szWarning, 1898);
	    *(szTempMsg+1898) = 0;
      	szWarning = szTempMsg;  //Make szWarning point to the truncated buffer instead.. 
	} 
		    
	mysql_real_escape_string(conn, szSafeString, szWarning, strlen(szWarning));
	
	snprintf(szSQL, sizeof(szSQL), "select warningId from warning where handled is null and lastWarned >= DATE_SUB(NOW(), INTERVAL 1 DAY) and warning = '%s'", szSafeString);
	if (mysql_query(conn, szSQL)) {
		fprintf(stderr, "**** ERROR ******* While finding warning: %s\n%s\n", szSQL, mysql_error(conn));
		mysql_close(conn);
		return;
	}
    
	MYSQL_RES *res = mysql_use_result(conn);

	if (row = mysql_fetch_row(res)) 
	{
        int nWarningId = atoi(row[0]);
	    char szSQL[200];
		sprintf(szSQL, "update warning set lastWarned = now(), count = count + 1 where warningId = %d", nWarningId);
    	if (mysql_query(conn, szSQL))
		    fprintf(stderr, "**** ERROR ******* While updating warning: %s\n", mysql_error(conn));
	}
	else 
	{
		snprintf(szSQL, sizeof(szSQL), "insert into warning (warning) values ('%s')", szSafeString);
    	if (mysql_query(conn, szSQL))
		    fprintf(stderr, "**** ERROR ******* While inserting warning: %s\n", mysql_error(conn));
	}
	mysql_close(conn);
}
*/

int addPendingWgetOk(et_wgetCategories eCategory, char *lpUrl, int nRegardingId)  //et_wgetCategories are defined in tarallink.c
{
    char szSafeString[2000];
    if (strlen(lpUrl) >= sizeof(szSafeString) -100)
    {
            char *lpMsg = "********* ERROR ******** Url is too long in taralink addPendingWget()"; 
	        fprintf(stderr, "%s\n", lpMsg);
	        return 0;
    } 
    else
    {
		char szSQL[2500];
		MYSQL *conn = getConnection();
		mysql_real_escape_string(conn, szSafeString, lpUrl, strlen(lpUrl));
		char *lpCategory;
		switch (eCategory) 
		{
		    case e_wget_assistanceRequest:
		        lpCategory = "'AssistanceRequest'";
		        break;
		    case e_wget_other:
		        lpCategory = "'Other'";
		        break;
		    default: 
		        lpCategory = "NULL";
		}
		sprintf(szSQL, "insert into pendingWget(url, category, regardingId) values('%s', %s, %d)", szSafeString, lpCategory, nRegardingId);

		int nRetval = 1;
		if (mysql_query(conn, szSQL))
		{
			fprintf(stderr, "**** ERROR ******* While finding warning: %s\n%s\n", szSQL, mysql_error(conn));
			nRetval = 0;
		}
		mysql_close(conn);
  	    return nRetval;
	}
}


/* Record the current severity of one tagged connection (port 0: all ports of
 * the address). hackReport keeps one row per incident, with the first port and
 * the highest severity; the web pages look up the connection here.
 * bMayLower: a registered partner, or our own observation of the tag. Anybody
 * can send UDP, so other senders can only raise the severity. */
void setHackReportConnection(MYSQL *conn, uint32_t ip, unsigned short port, unsigned long long nReportId, unsigned int nSeverity, bool bMayLower)
{
    char szSql[600];

    if (!nReportId || (!bMayLower && !nSeverity))
        return;

    snprintf(szSql, sizeof(szSql),
        "insert into hackReportConnection (ip, port, reportId, severity, lastSeen) values (%u, %u, %llu, %u, now(6)) "
        "on duplicate key update reportId = values(reportId), "
        "severity = %s, lastSeen = values(lastSeen)",
        ip, (unsigned int)port, nReportId, nSeverity,
        bMayLower ? "values(severity)" : "greatest(severity, values(severity))");
    if (mysql_query(conn, szSql))
        printf("hackReportConnection update failed: %s\n", mysql_error(conn));
}

/* Is this sender one of our registered partner routers? */
static bool isRegisteredPartnerSender(MYSQL *conn, uint32_t nSenderIp)
{
    char szSql[200];
    bool bFound = false;

    snprintf(szSql, sizeof(szSql),
        "select 1 from partnerRouter where (%u & nettmask) = (ip & nettmask) limit 1", nSenderIp);
    if (mysql_query(conn, szSql)) {
        printf("partnerRouter lookup failed: %s\n", mysql_error(conn));
        return false;
    }
    MYSQL_RES *res = mysql_store_result(conn);
    if (res) {
        bFound = mysql_num_rows(res) > 0;
        mysql_free_result(res);
    }
    return bFound;
}

/* A repeat of the same incident within this many minutes of its lastSeen
 * refreshes the existing hack report instead of adding a new one.
 * Keep in step with HACK_REPORT_INCIDENT_WINDOW_MINUTES in html/script/report.php. */
#define HACK_REPORT_INCIDENT_WINDOW_MINUTES 60
#define HR_STR2(x) #x
#define HR_STR(x) HR_STR2(x)

/* One report per incident: the same reporter (sentByIp) reporting the same
 * source IP in the same category is one incident while it keeps recurring.
 * Source ports change with every connection, so they are not part of the key,
 * except when the source is this unit's own address (adminIP): then the port is
 * what identifies the NAT'ed device (later recorded in hackReport.unitId), so
 * reports about different devices stay separate.
 * When the report names the infected unit on the sender (nIncidentUnitId, from
 * the " unit=" tag in ELABORATED_THREAT_INFO, stored as remoteUnitId), that unit
 * is part of the key; it outlives individual infection records. Otherwise, when
 * it names the sender's infection (INFECTION_ID, unique per sender), that
 * infection is. Either way, different infected devices behind the same sender
 * stay separate incidents while one device's new connections refresh its own.
 * Returns the reportId of the refreshed incident, 0 if a new report is needed. */
static unsigned long long refreshHackReportIncident(MYSQL *conn, uint32_t ip, unsigned short port, uint32_t nSenderIp, const char *cCategory, unsigned int nIncidentUnitId, unsigned int nInfectionId, unsigned int nSeverity)
{
    const char *sql =
        "update hackReport set reportId = last_insert_id(reportId), count = count + 1, severity = greatest(severity, ?), lastSeen = now() "
        "where ip = ? and sentByIp = ? and hrCategory = ? "
        "and lastSeen >= now() - interval " HR_STR(HACK_REPORT_INCIDENT_WINDOW_MINUTES) " minute "
        "and (ip <> (select adminIP from setup limit 1) or port = ?) "
        "and (case when ? > 0 then remoteUnitId = ? when ? > 0 then infectionId = ? else 1 end) "
        "order by lastSeen desc limit 1";
    MYSQL_STMT *stmt = mysql_stmt_init(conn);
    if (!stmt)
        return 0;
    if (mysql_stmt_prepare(stmt, sql, strlen(sql)) != 0) {
        printf("hackReport incident prepare failed: %s\n", mysql_stmt_error(stmt));
        mysql_stmt_close(stmt);
        return 0;
    }

    unsigned long nCategoryLen = strlen(cCategory);
    MYSQL_BIND param[9];
    memset(param, 0, sizeof(param));
    param[0].buffer_type = MYSQL_TYPE_LONG;
    param[0].buffer = &nSeverity;
    param[0].is_unsigned = 1;
    param[1].buffer_type = MYSQL_TYPE_LONG;
    param[1].buffer = &ip;
    param[1].is_unsigned = 1;
    param[2].buffer_type = MYSQL_TYPE_LONG;
    param[2].buffer = &nSenderIp;
    param[2].is_unsigned = 1;
    param[3].buffer_type = MYSQL_TYPE_STRING;
    param[3].buffer = (char *)cCategory;
    param[3].buffer_length = nCategoryLen;
    param[3].length = &nCategoryLen;
    param[4].buffer_type = MYSQL_TYPE_SHORT;
    param[4].buffer = &port;
    param[4].is_unsigned = 1;
    param[5].buffer_type = MYSQL_TYPE_LONG;
    param[5].buffer = &nIncidentUnitId;
    param[5].is_unsigned = 1;
    param[6].buffer_type = MYSQL_TYPE_LONG;
    param[6].buffer = &nIncidentUnitId;
    param[6].is_unsigned = 1;
    param[7].buffer_type = MYSQL_TYPE_LONG;
    param[7].buffer = &nInfectionId;
    param[7].is_unsigned = 1;
    param[8].buffer_type = MYSQL_TYPE_LONG;
    param[8].buffer = &nInfectionId;
    param[8].is_unsigned = 1;

    unsigned long long nRefreshed = 0;
    if (mysql_stmt_bind_param(stmt, param) != 0 || mysql_stmt_execute(stmt) != 0)
        printf("hackReport incident refresh failed: %s\n", mysql_stmt_error(stmt));
    else if (mysql_stmt_affected_rows(stmt) == 1)
        nRefreshed = mysql_stmt_insert_id(stmt);
    mysql_stmt_close(stmt);
    return nRefreshed;
}

void insertHackReportForUnit(MYSQL *conn, uint32_t ip, unsigned short port, uint32_t nSenderIp, char *cCategory, char *cInfo, unsigned int nRemoteUnitId, unsigned int nInfectionId, unsigned int nSeverity, unsigned int nBotnetId, unsigned int nIncidentUnitId);

void insertHackReport(MYSQL *conn, uint32_t ip, unsigned short port, uint32_t nSenderIp, char *cCategory, char *cInfo, unsigned int nRemoteUnitId, unsigned int nInfectionId, unsigned int nSeverity, unsigned int nBotnetId)
{
    insertHackReportForUnit(conn, ip, port, nSenderIp, cCategory, cInfo, nRemoteUnitId, nInfectionId, nSeverity, nBotnetId, 0);
}

/* nIncidentUnitId: the infected unit on the sender when the report names one
 * (it must also be the value stored as nRemoteUnitId), otherwise 0. */
void insertHackReportForUnit(MYSQL *conn, uint32_t ip, unsigned short port, uint32_t nSenderIp, char *cCategory, char *cInfo, unsigned int nRemoteUnitId, unsigned int nInfectionId, unsigned int nSeverity, unsigned int nBotnetId, unsigned int nIncidentUnitId)
{
    bool bPrivateConnection = false;
    if (!conn)
    {
        bPrivateConnection = true;
        conn = getConnection();
    }

    if (!cCategory)
        cCategory = "other";

    /* nSenderIp 0: from our own traffic report, not from a message. */
    bool bMayLower = !nSenderIp || isRegisteredPartnerSender(conn, nSenderIp);
    unsigned long long nReportId = refreshHackReportIncident(conn, ip, port, nSenderIp, cCategory, nIncidentUnitId, nInfectionId, nSeverity);
    if (nReportId)
    {
        setHackReportConnection(conn, ip, port, nReportId, nSeverity, bMayLower);
        printf("hackReport incident refreshed (lastSeen): %u from %u, category: %s\n", ip, nSenderIp, cCategory);
        if (bPrivateConnection)
            mysql_close(conn);
        return;
    }

    MYSQL_STMT *stmt = mysql_stmt_init(conn);
    MYSQL_BIND param[9];
    memset(param, 0, sizeof(param));

    const char *sql = "insert into hackReport (ip, port, sentByIp, hrCategory, why, remoteUnitId, infectionId, severity, botnetId) values (?, ?, ?, ?, ?, ?, ?, ?, ?)";

    if (mysql_stmt_prepare(stmt, sql, strlen(sql)) != 0) {
        printf("prepare failed: %s\n", mysql_stmt_error(stmt));
        if (bPrivateConnection)
            mysql_close(conn);
        return;
    }

    /* ---- VALUES ---- */
    printf("Insert hackReport: %u:%u, info: %s, severity: %u, inf.id: %u\n", ip, port, cInfo, nSeverity, nInfectionId);

   /* struct in_addr addr;
    if (inet_aton(cSourceIp, &addr) == 0) {
        printf("Invalid IP: %s\n", cSourceIp);
        return;
    }*/

    if (!cInfo)
        cInfo = "";

    char szInfo[300];
    strncpy(szInfo, cInfo, sizeof(szInfo));
    unsigned long cInfoLen = strlen(szInfo);

    char szCategory[40];
    strncpy(szCategory, cCategory, sizeof(szCategory));
    unsigned long cCategoryLen = strlen(szCategory);

    //printf("Setting up params\n");

    /* ---- BIND ---- */
    param[0].buffer_type = MYSQL_TYPE_LONG;
    param[0].buffer = &ip;
    param[0].is_unsigned = 1;

    param[1].buffer_type = MYSQL_TYPE_SHORT;
    param[1].buffer = &port;
    param[1].is_unsigned = 1;

    param[2].buffer_type = MYSQL_TYPE_LONG;
    param[2].buffer = &nSenderIp;       //260515 - Used to be: sentByIp;
    param[2].is_unsigned = 1;

    param[3].buffer_type   = MYSQL_TYPE_STRING;
    param[3].buffer        = cCategory;
    param[3].buffer_length = cCategoryLen;
    param[3].length        = &cCategoryLen;

    param[4].buffer_type   = MYSQL_TYPE_STRING;
    param[4].buffer        = szInfo;
    param[4].buffer_length = cInfoLen;
    param[4].length        = &cInfoLen;

    param[5].buffer_type = MYSQL_TYPE_LONG;
    param[5].buffer = &nRemoteUnitId;
    param[5].is_unsigned = 1;

    param[6].buffer_type = MYSQL_TYPE_LONG;
    param[6].buffer = &nInfectionId;
    param[6].is_unsigned = 1;

    param[7].buffer_type = MYSQL_TYPE_LONG;
    param[7].buffer = &nSeverity;
    param[7].is_unsigned = 1;

    param[8].buffer_type = MYSQL_TYPE_LONG;
    param[8].buffer = &nBotnetId;
    param[8].is_unsigned = 1;

    //printf("Binding params\n");

    /* ---- BIND PARAMS ---- */
    if (mysql_stmt_bind_param(stmt, param) != 0) {
        printf("bind failed: %s\n", mysql_stmt_error(stmt));
        if (bPrivateConnection)
            mysql_close(conn);        
        return;
    }
    //printf("Executing\n");

    /* ---- EXECUTE ---- */
    if (mysql_stmt_execute(stmt) != 0) {
        printf("execute failed: %s\n", mysql_stmt_error(stmt));
        if (bPrivateConnection)
            mysql_close(conn);
        return;
    }   

    nReportId = mysql_stmt_insert_id(stmt);
    mysql_stmt_close(stmt);
    setHackReportConnection(conn, ip, port, nReportId, nSeverity, bMayLower);
    if (bPrivateConnection)
        mysql_close(conn);
}


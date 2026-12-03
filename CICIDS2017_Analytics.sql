USE [CICIDS2017 Database];
GO

-- Overview KPIs for Power BI
CREATE OR ALTER VIEW dbo.vw_Overview AS
SELECT
    COUNT(*) AS Total_Flows,
    SUM(CASE WHEN UPPER(d.label) <> 'BENIGN' THEN 1 ELSE 0 END) AS Attack_Flows,
    SUM(CASE WHEN UPPER(d.label) = 'BENIGN' THEN 1 ELSE 0 END) AS Benign_Flows,
    CAST(100.0 * SUM(CASE WHEN UPPER(d.label) <> 'BENIGN' THEN 1 ELSE 0 END) / NULLIF(COUNT(*), 0) AS decimal(5, 2)) AS Attack_Percentage,
    SUM(CAST(f.total_fwd_packets AS bigint) + f.total_backward_packets) AS Total_Packets,
    SUM(CAST(f.total_length_of_fwd_packets AS bigint) + f.total_length_of_bwd_packets) AS Total_Bytes,
    MIN(f.[timestamp]) AS First_Flow_Timestamp,
    MAX(f.[timestamp]) AS Last_Flow_Timestamp
FROM dbo.Fact_Network_Flows AS f
JOIN dbo.Dim_Label AS d ON d.Label_ID = f.Label_ID;
GO

-- Attack counts and share by label
CREATE OR ALTER VIEW dbo.vw_Attack_Distribution AS
SELECT
    d.label AS Traffic_Label,
    CASE
        WHEN UPPER(d.label) = 'BENIGN' THEN 'Benign'
        WHEN UPPER(d.label) IN ('DOS HULK', 'DOS GOLDENEYE', 'DOS SLOWLORIS', 'DOS SLOWHTTPTEST', 'DDOS') THEN 'DoS / DDoS'
        WHEN UPPER(d.label) = 'PORTSCAN' THEN 'Reconnaissance'
        WHEN UPPER(d.label) IN ('FTP-PATATOR', 'SSH-PATATOR') THEN 'Brute Force'
        WHEN UPPER(d.label) = 'BOT' THEN 'Botnet'
        WHEN UPPER(d.label) = 'INFILTRATION' THEN 'Infiltration'
        WHEN UPPER(d.label) = 'HEARTBLEED' THEN 'Heartbleed'
        WHEN UPPER(d.label) LIKE 'WEB ATTACK%' THEN 'Web Attack'
        ELSE 'Other'
    END AS Attack_Category,
    COUNT(*) AS Flow_Count,
    SUM(CAST(f.total_fwd_packets AS bigint) + f.total_backward_packets) AS Packet_Count,
    SUM(CAST(f.total_length_of_fwd_packets AS bigint) + f.total_length_of_bwd_packets) AS Total_Bytes,
    CAST(100.0 * COUNT(*) / NULLIF((SELECT COUNT(*) FROM dbo.Fact_Network_Flows), 0) AS decimal(5, 2)) AS Percentage_Of_All_Flows
FROM dbo.Fact_Network_Flows AS f
JOIN dbo.Dim_Label AS d ON d.Label_ID = f.Label_ID
GROUP BY d.label;
GO

-- Most attacked destination ports
CREATE OR ALTER VIEW dbo.vw_Attacked_Ports AS
SELECT
    f.destination_port AS Destination_Port,
    CASE f.destination_port
        WHEN 20 THEN 'FTP-Data'
        WHEN 21 THEN 'FTP'
        WHEN 22 THEN 'SSH'
        WHEN 23 THEN 'Telnet'
        WHEN 25 THEN 'SMTP'
        WHEN 53 THEN 'DNS'
        WHEN 80 THEN 'HTTP'
        WHEN 110 THEN 'POP3'
        WHEN 143 THEN 'IMAP'
        WHEN 443 THEN 'HTTPS'
        WHEN 445 THEN 'SMB'
        WHEN 993 THEN 'IMAPS'
        WHEN 995 THEN 'POP3S'
        WHEN 3306 THEN 'MySQL'
        WHEN 3389 THEN 'RDP'
        WHEN 8080 THEN 'HTTP-Alt'
        ELSE 'Other'
    END AS Service,
    COUNT(*) AS Attack_Flow_Count,
    COUNT(DISTINCT f.Label_ID) AS Distinct_Attack_Types,
    SUM(CAST(f.total_fwd_packets AS bigint) + f.total_backward_packets) AS Attack_Packet_Count,
    SUM(CAST(f.total_length_of_fwd_packets AS bigint) + f.total_length_of_bwd_packets) AS Attack_Bytes
FROM dbo.Fact_Network_Flows AS f
JOIN dbo.Dim_Label AS d ON d.Label_ID = f.Label_ID
WHERE UPPER(d.label) <> 'BENIGN'
GROUP BY f.destination_port;
GO

-- Hourly traffic summary
CREATE OR ALTER VIEW dbo.vw_Hourly_Traffic AS
SELECT
    DATETIMEFROMPARTS(YEAR(f.[timestamp]), MONTH(f.[timestamp]), DAY(f.[timestamp]), DATEPART(HOUR, f.[timestamp]), 0, 0, 0) AS Traffic_Hour,
    DATEPART(HOUR, f.[timestamp]) AS Hour_Of_Day,
    COUNT(*) AS Total_Flows,
    SUM(CASE WHEN UPPER(d.label) <> 'BENIGN' THEN 1 ELSE 0 END) AS Attack_Flows,
    SUM(CASE WHEN UPPER(d.label) = 'BENIGN' THEN 1 ELSE 0 END) AS Benign_Flows
FROM dbo.Fact_Network_Flows AS f
JOIN dbo.Dim_Label AS d ON d.Label_ID = f.Label_ID
GROUP BY
    DATETIMEFROMPARTS(YEAR(f.[timestamp]), MONTH(f.[timestamp]), DAY(f.[timestamp]), DATEPART(HOUR, f.[timestamp]), 0, 0, 0),
    DATEPART(HOUR, f.[timestamp]);
GO

-- 10-minute traffic summary
CREATE OR ALTER VIEW dbo.vw_10min_Traffic AS
SELECT
    DATETIMEFROMPARTS(YEAR(f.[timestamp]), MONTH(f.[timestamp]), DAY(f.[timestamp]), DATEPART(HOUR, f.[timestamp]), (DATEPART(MINUTE, f.[timestamp]) / 10) * 10, 0, 0) AS time_bucket_10min,
    COUNT(*) AS total_flows,
    SUM(CASE WHEN UPPER(d.label) <> 'BENIGN' THEN 1 ELSE 0 END) AS attack_flows,
    SUM(CASE WHEN UPPER(d.label) = 'BENIGN' THEN 1 ELSE 0 END) AS benign_flows,
    SUM(CAST(f.total_fwd_packets AS bigint) + f.total_backward_packets) AS total_packets,
    SUM(CAST(f.total_length_of_fwd_packets AS bigint) + f.total_length_of_bwd_packets) AS total_bytes
FROM dbo.Fact_Network_Flows AS f
JOIN dbo.Dim_Label AS d ON d.Label_ID = f.Label_ID
GROUP BY
    DATETIMEFROMPARTS(YEAR(f.[timestamp]), MONTH(f.[timestamp]), DAY(f.[timestamp]), DATEPART(HOUR, f.[timestamp]), (DATEPART(MINUTE, f.[timestamp]) / 10) * 10, 0, 0);
GO

-- Average traffic behavior by label
CREATE OR ALTER VIEW dbo.vw_Behavior_By_Label AS
SELECT
    d.label AS label,
    CASE
        WHEN UPPER(d.label) = 'BENIGN' THEN 'Benign'
        WHEN UPPER(d.label) IN ('DOS HULK', 'DOS GOLDENEYE', 'DOS SLOWLORIS', 'DOS SLOWHTTPTEST', 'DDOS') THEN 'DoS / DDoS'
        WHEN UPPER(d.label) = 'PORTSCAN' THEN 'Reconnaissance'
        WHEN UPPER(d.label) IN ('FTP-PATATOR', 'SSH-PATATOR') THEN 'Brute Force'
        WHEN UPPER(d.label) = 'BOT' THEN 'Botnet'
        WHEN UPPER(d.label) = 'INFILTRATION' THEN 'Infiltration'
        WHEN UPPER(d.label) = 'HEARTBLEED' THEN 'Heartbleed'
        WHEN UPPER(d.label) LIKE 'WEB ATTACK%' THEN 'Web Attack'
        ELSE 'Other'
    END AS attack_category,
    COUNT(*) AS flow_count,
    AVG(CAST(f.flow_duration AS float)) / 1000000.0 AS avg_duration_sec,
    AVG(f.flow_bytes_per_s) AS avg_bytes_per_s,
    AVG(f.flow_packets_per_s) AS avg_packets_per_s,
    AVG(f.average_packet_size) AS avg_packet_size,
    AVG(CAST(f.syn_flag_count AS float)) AS syn_flag_rate,
    AVG(CAST(f.rst_flag_count AS float)) AS rst_flag_rate,
    SUM(CAST(f.total_fwd_packets AS bigint) + f.total_backward_packets) AS total_packets,
    SUM(CAST(f.total_length_of_fwd_packets AS bigint) + f.total_length_of_bwd_packets) AS total_bytes
FROM dbo.Fact_Network_Flows AS f
JOIN dbo.Dim_Label AS d ON d.Label_ID = f.Label_ID
GROUP BY d.label;
GO

-- Main view matching Power BI Flows table
CREATE OR ALTER VIEW dbo.vw_PowerBI_Flows AS
SELECT
    f.[timestamp],
    f.destination_port,
    f.flow_duration,
    f.total_fwd_packets,
    f.total_backward_packets,
    f.total_length_of_fwd_packets,
    f.total_length_of_bwd_packets,
    f.fwd_packet_length_max,
    f.fwd_packet_length_min,
    f.fwd_packet_length_mean,
    f.fwd_packet_length_std,
    f.bwd_packet_length_max,
    f.bwd_packet_length_min,
    f.bwd_packet_length_mean,
    f.bwd_packet_length_std,
    f.flow_bytes_per_s,
    f.flow_packets_per_s,
    f.flow_iat_mean,
    f.flow_iat_std,
    f.flow_iat_max,
    f.flow_iat_min,
    f.fwd_iat_total,
    f.fwd_iat_mean,
    f.fwd_iat_std,
    f.fwd_iat_max,
    f.fwd_iat_min,
    f.bwd_iat_total,
    f.bwd_iat_mean,
    f.bwd_iat_std,
    f.bwd_iat_max,
    f.bwd_iat_min,
    CAST(f.fwd_psh_flags AS int) AS fwd_psh_flags,
    f.bwd_psh_flags,
    f.fwd_urg_flags,
    f.bwd_urg_flags,
    f.fwd_header_length,
    f.bwd_header_length,
    CAST(f.fwd_packets_per_s AS float) AS fwd_packets_per_s,
    f.bwd_packets_per_s,
    f.min_packet_length,
    f.max_packet_length,
    f.packet_length_mean,
    f.packet_length_std,
    f.packet_length_variance,
    CAST(f.fin_flag_count AS int) AS fin_flag_count,
    CAST(f.syn_flag_count AS int) AS syn_flag_count,
    CAST(f.rst_flag_count AS int) AS rst_flag_count,
    CAST(f.psh_flag_count AS int) AS psh_flag_count,
    CAST(f.ack_flag_count AS int) AS ack_flag_count,
    CAST(f.urg_flag_count AS int) AS urg_flag_count,
    f.cwe_flag_count,
    f.ece_flag_count,
    f.down_per_up_ratio,
    f.average_packet_size,
    f.avg_fwd_segment_size,
    f.avg_bwd_segment_size,
    f.fwd_header_length_1,
    f.subflow_fwd_packets,
    f.subflow_fwd_bytes,
    f.subflow_bwd_packets,
    f.subflow_bwd_bytes,
    f.init_win_bytes_forward,
    f.init_win_bytes_backward,
    f.act_data_pkt_fwd,
    f.min_seg_size_forward,
    CAST(f.active_mean AS float) AS active_mean,
    f.active_std,
    f.active_max,
    f.active_min,
    f.idle_mean,
    f.idle_std,
    f.idle_max,
    f.idle_min,
    d.label,
    CASE WHEN UPPER(d.label) = 'BENIGN' THEN 0 ELSE 1 END AS is_attack,
    CASE
        WHEN UPPER(d.label) = 'BENIGN' THEN 'Benign'
        WHEN UPPER(d.label) IN ('DOS HULK', 'DOS GOLDENEYE', 'DOS SLOWLORIS', 'DOS SLOWHTTPTEST', 'DDOS') THEN 'DoS / DDoS'
        WHEN UPPER(d.label) = 'PORTSCAN' THEN 'Reconnaissance'
        WHEN UPPER(d.label) IN ('FTP-PATATOR', 'SSH-PATATOR') THEN 'Brute Force'
        WHEN UPPER(d.label) = 'BOT' THEN 'Botnet'
        WHEN UPPER(d.label) = 'INFILTRATION' THEN 'Infiltration'
        WHEN UPPER(d.label) = 'HEARTBLEED' THEN 'Heartbleed'
        WHEN UPPER(d.label) LIKE 'WEB ATTACK%' THEN 'Web Attack'
        ELSE 'Other'
    END AS attack_category,
    CASE f.destination_port
        WHEN 20 THEN 'FTP-Data'
        WHEN 21 THEN 'FTP'
        WHEN 22 THEN 'SSH'
        WHEN 23 THEN 'Telnet'
        WHEN 25 THEN 'SMTP'
        WHEN 53 THEN 'DNS'
        WHEN 80 THEN 'HTTP'
        WHEN 110 THEN 'POP3'
        WHEN 143 THEN 'IMAP'
        WHEN 443 THEN 'HTTPS'
        WHEN 445 THEN 'SMB'
        WHEN 993 THEN 'IMAPS'
        WHEN 995 THEN 'POP3S'
        WHEN 3306 THEN 'MySQL'
        WHEN 3389 THEN 'RDP'
        WHEN 8080 THEN 'HTTP-Alt'
        ELSE 'Other'
    END AS service,
    DATEPART(HOUR, f.[timestamp]) AS hour_of_day,
    DATETIMEFROMPARTS(YEAR(f.[timestamp]), MONTH(f.[timestamp]), DAY(f.[timestamp]), DATEPART(HOUR, f.[timestamp]), (DATEPART(MINUTE, f.[timestamp]) / 10) * 10, 0, 0) AS time_bucket_10min,
    CAST(f.total_fwd_packets AS bigint) + f.total_backward_packets AS total_packets,
    CAST(f.total_length_of_fwd_packets AS bigint) + f.total_length_of_bwd_packets AS total_bytes,
    CASE
        WHEN f.flow_duration < 100000 THEN '<0.1s'
        WHEN f.flow_duration < 500000 THEN '0.1-0.5s'
        WHEN f.flow_duration < 1000000 THEN '0.5-1s'
        ELSE '>1s'
    END AS duration_bucket,
    CASE
        WHEN f.flow_duration < 100000 THEN 1
        WHEN f.flow_duration < 500000 THEN 2
        WHEN f.flow_duration < 1000000 THEN 3
        ELSE 4
    END AS duration_bucket_order
FROM dbo.Fact_Network_Flows AS f
JOIN dbo.Dim_Label AS d ON d.Label_ID = f.Label_ID;
GO

-- Indexes for faster Power BI queries
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID('dbo.Fact_Network_Flows') AND name = 'IX_Fact_Network_Flows_Label_Timestamp')
    CREATE NONCLUSTERED INDEX IX_Fact_Network_Flows_Label_Timestamp
        ON dbo.Fact_Network_Flows (Label_ID, [timestamp])
        INCLUDE (destination_port, total_fwd_packets, total_backward_packets, total_length_of_fwd_packets, total_length_of_bwd_packets);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID('dbo.Fact_Network_Flows') AND name = 'IX_Fact_Network_Flows_DestinationPort_Label')
    CREATE NONCLUSTERED INDEX IX_Fact_Network_Flows_DestinationPort_Label
        ON dbo.Fact_Network_Flows (destination_port, Label_ID)
        INCLUDE (total_fwd_packets, total_backward_packets, total_length_of_fwd_packets, total_length_of_bwd_packets);
GO

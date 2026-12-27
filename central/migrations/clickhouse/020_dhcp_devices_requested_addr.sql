-- Fix: a device's address came only from an ack (yiaddr) or the client's ciaddr. gdpi does not
-- see the acks of the appliance's own Kea, which leave through linux-cp (lab 2026-12-27,
-- TEL-07), so a device that got its address from the appliance had none, and its client page
-- no device. A request's requested address (option 50: the address a client takes after an
-- offer, or asks back after a reboot) now also gives the address. An ack or a ciaddr still wins
-- when it is the latest message with an address. A request the server refuses (NAK) leaves the
-- address it asked for until the next message with one.
DROP VIEW IF EXISTS gencore.dhcp_devices_mv;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.dhcp_devices_mv TO gencore.dhcp_devices AS
SELECT e.device_id AS device_id, e.mac AS mac, min(e.ts) AS first_seen, max(e.ts) AS last_seen,
       argMaxStateIf(e.hostname, e.ts, e.msg_type != 'ack' AND e.hostname != '') AS hostname,
       argMaxStateIf(toString(e.vendor_class), e.ts, e.msg_type != 'ack') AS vendor_class,
       argMaxStateIf(toString(e.fingerprint), e.ts, e.msg_type != 'ack' AND e.fingerprint != '') AS fingerprint,
       argMaxStateIf(toString(e.os_family), e.ts, e.msg_type != 'ack' AND (e.fingerprint != '' OR e.vendor_class != '')) AS os_family,
       argMaxStateIf(toString(e.device_type), e.ts, e.msg_type != 'ack' AND (e.fingerprint != '' OR e.vendor_class != '')) AS device_type,
       argMaxStateIf(if(e.addr != toIPv6('::'), e.addr, e.requested_addr), e.ts,
                     e.addr != toIPv6('::') OR (e.msg_type = 'request' AND e.requested_addr != toIPv6('::'))) AS addr,
       count() AS messages
FROM gencore.dhcp_events AS e
WHERE e.mac != ''
GROUP BY e.device_id, e.mac;

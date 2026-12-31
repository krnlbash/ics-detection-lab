##! Network-based detection for modbus-mirage attacks, straight from Modbus TCP
##! traffic using Zeek's built-in Modbus analyzer. This is the "from the wire"
##! counterpart to the gateway log rules: a sensor that sees the traffic needs
##! no cooperation from the target or the gateway.
##!
##! DRAFT. Validate against a real capture, and confirm the Modbus event
##! signatures match your Zeek version, before relying on it:
##!   zeek -r capture.pcap detections/zeek/modbus-mirage.zeek
##! Notices land in notice.log.

@load base/protocols/modbus
@load base/frameworks/notice

module ModbusMirage;

export {
    redef enum Notice::Type += {
        Unauthorized_Write,   ## a write from a host that is not the trusted console
        Bulk_Read,            ## one read pulling a whole block (enumeration)
        Request_Flood,        ## too many requests from one host in the window
        Critical_Write,       ## a write to a protected register/coil
    };

    ## Ports to treat as Modbus (the lab uses 15020-15022, not just 502).
    const modbus_ports: set[port] = { 502/tcp, 15020/tcp, 15021/tcp, 15022/tcp } &redef;

    ## The operator console(s) permitted to issue writes.
    const trusted_write_hosts: set[addr] = { 127.0.0.2 } &redef;

    ## A single read of this many items or more is treated as a block read.
    const bulk_read_threshold: count = 10 &redef;

    ## Protected coils/registers that no routine client should write.
    const protected_coils: set[count] = { 16, 17 } &redef;
    const protected_registers: set[count] = { 100, 101 } &redef;

    ## Flood: this many requests from one source within the interval.
    const flood_threshold: count = 20 &redef;
    const flood_interval: interval = 5 sec &redef;
}

## Per-source request counter over a sliding window.
global req_counts: table[addr] of count &default=0 &create_expire=flood_interval;

event zeek_init()
    {
    for ( p in modbus_ports )
        Analyzer::register_for_port(Analyzer::ANALYZER_MODBUS, p);
    }

function tick(c: connection)
    {
    local h = c$id$orig_h;
    ++req_counts[h];
    if ( req_counts[h] == flood_threshold )
        NOTICE([$note=Request_Flood, $conn=c,
                $msg=fmt("Modbus request flood from %s (%d in %s)",
                         h, flood_threshold, flood_interval),
                $identifier=cat(h)]);
    }

function note_write(c: connection, headers: ModbusHeaders, what: string)
    {
    if ( c$id$orig_h !in trusted_write_hosts )
        NOTICE([$note=Unauthorized_Write, $conn=c,
                $msg=fmt("Modbus %s from untrusted host %s (fc=%d)",
                         what, c$id$orig_h, headers$function_code),
                $identifier=cat(c$id$orig_h)]);
    }

function note_bulk(c: connection, quantity: count, what: string, start_address: count)
    {
    if ( quantity >= bulk_read_threshold )
        NOTICE([$note=Bulk_Read, $conn=c,
                $msg=fmt("Modbus bulk %s qty=%d from %s", what, quantity, c$id$orig_h),
                $identifier=cat(c$id$orig_h, start_address)]);
    }

# ---- writes (unauthorized-write detection) ----
event modbus_write_single_coil_request(c: connection, headers: ModbusHeaders, address: count, value: count)
    {
    note_write(c, headers, "write single coil");
    if ( address in protected_coils )
        NOTICE([$note=Critical_Write, $conn=c,
                $msg=fmt("Modbus write to protected coil %d from %s", address, c$id$orig_h),
                $identifier=cat(c$id$orig_h, address)]);
    tick(c);
    }

event modbus_write_single_register_request(c: connection, headers: ModbusHeaders, address: count, value: count)
    {
    note_write(c, headers, "write single register");
    if ( address in protected_registers )
        NOTICE([$note=Critical_Write, $conn=c,
                $msg=fmt("Modbus write to protected register %d from %s", address, c$id$orig_h),
                $identifier=cat(c$id$orig_h, address)]);
    tick(c);
    }

event modbus_write_multiple_coils_request(c: connection, headers: ModbusHeaders, start_address: count, coils: ModbusCoils)
    { note_write(c, headers, "write multiple coils"); tick(c); }

event modbus_write_multiple_registers_request(c: connection, headers: ModbusHeaders, start_address: count, registers: ModbusRegisters)
    { note_write(c, headers, "write multiple registers"); tick(c); }

# ---- reads (bulk-read / enumeration detection) ----
event modbus_read_coils_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
    { note_bulk(c, quantity, "coil read", start_address); tick(c); }

event modbus_read_discrete_inputs_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
    { note_bulk(c, quantity, "discrete-input read", start_address); tick(c); }

event modbus_read_holding_registers_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
    { note_bulk(c, quantity, "holding-register read", start_address); tick(c); }

event modbus_read_input_registers_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
    { note_bulk(c, quantity, "input-register read", start_address); tick(c); }

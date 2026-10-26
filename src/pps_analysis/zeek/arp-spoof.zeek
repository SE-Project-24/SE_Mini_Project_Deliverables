@load base/frameworks/notice

module PPS;

export {
    redef enum Notice::Type += { ARP_Binding_Conflict };
    const arp_window = 60sec &redef;
}

type Binding: record {
    mac: string;
    seen: time;
};
global bindings: table[addr] of Binding &write_expire=arp_window;

function observe_arp(ip: addr, mac: string)
    {
    # ARP probes have no usable sender binding.
    if ( ip == 0.0.0.0 || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" )
        return;
    local now = network_time();
    if ( ip in bindings && now - bindings[ip]$seen <= arp_window && bindings[ip]$mac != mac )
        NOTICE([$note=ARP_Binding_Conflict, $src=ip,
                $msg=fmt("Suspected ARP spoofing: %s claimed by %s and %s", ip, bindings[ip]$mac, mac),
                $identifier=fmt("%s/%s/%s", ip, bindings[ip]$mac, mac)]);
    bindings[ip] = [$mac=mac, $seen=now];
    }

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
    {
    observe_arp(SPA, SHA);
    }

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
    {
    observe_arp(SPA, SHA);
    }

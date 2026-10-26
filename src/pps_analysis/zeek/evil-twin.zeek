@load base/frameworks/notice

module PPS;

export {
    redef enum Notice::Type += { Unexpected_BSSID };
    global approve_ap: function(ssid: string, bssid: string);
    global observe_ap: function(ts: time, ssid: string, bssid: string);
}

global approved_ssids: set[string];
global approved_aps: set[string, string];
global reported_aps: set[string, string];

function approve_ap(ssid: string, bssid: string)
    {
    add approved_ssids[ssid];
    add approved_aps[ssid, bssid];
    }

# Called only with normalized beacon/probe-response evidence from the capture.
# Unknown SSIDs are outside this policy; first-seen BSSIDs are never trusted.
function observe_ap(ts: time, ssid: string, bssid: string)
    {
    if ( ssid !in approved_ssids || [ssid, bssid] in approved_aps || [ssid, bssid] in reported_aps )
        return;
    add reported_aps[ssid, bssid];
    NOTICE([$note=Unexpected_BSSID, $ts=ts,
            $msg=fmt("Suspected evil-twin AP: SSID %s advertised by unexpected BSSID %s", ssid, bssid),
            $sub=bssid, $identifier=fmt("%s/%s", ssid, bssid)]);
    }

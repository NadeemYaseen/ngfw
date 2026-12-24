#!/usr/bin/perl
# Sends one broadcast ARP frame, as arpspoof or a gratuitous ARP would (live tests of the L2
# guard, FW-14): arp-frame.pl <ifname> <op: 1 request, 2 reply> <sender MAC> <sender IP> <target IP>.
# Test tooling only; runs in the vpp-dev container, which has perl but no arping.
use strict; use Socket;
my ($if, $op, $smac, $sip, $tip) = @ARGV;
my $ifindex = `cat /sys/class/net/$if/ifindex`; chomp $ifindex;
my $mac = pack("H12", join("", split(/:/, $smac)));
my $bcast = pack("H12", "ffffffffffff");
my $frame = $bcast . $mac . pack("n", 0x0806) . pack("nnCCn", 1, 0x0800, 6, 4, $op)
  . $mac . inet_aton($sip) . ($op == 1 ? pack("H12", "000000000000") : $bcast) . inet_aton($tip);
$frame .= "\0" x (60 - length $frame);
socket(my $s, 17, 3, 0) or die "socket: $!";
my $sll = pack("S n i S C C a8", 17, 0x0806, $ifindex, 1, 0, 6, $bcast);
send($s, $frame, 0, $sll) or die "send: $!";

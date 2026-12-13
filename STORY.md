# Ticket 4: Front Door

Ticket 3 closed with a password and a question: what else on
Nimbus's network trusts that same kind of request without checking
it carefully enough? Ticket 4 is Dana's answer — the edge proxy
itself.

Nimbus's front door is a hand-rolled reverse proxy sitting in front
of an internal admin API that's supposed to be unreachable from
outside. A request-smuggling desync against the proxy reaches the
admin API directly anyway. Worse, the same proxy quietly forwards a
raw TCP port straight through to the admin API's own SSH daemon — a
bastion pattern nobody documented, let alone secured.

Dana flagged this one in capitals: "THE THING MEANT TO PROTECT IT IS
THE THING THAT LETS YOU IN." Her next ticket moves off this box
entirely and into the cluster it feeds.

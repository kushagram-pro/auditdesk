# vulnerable_vault

A small savings vault that is broken on purpose. Never deploy it.

| Where | What is planted |
| --- | --- |
| `init` | Can be called again by anyone, who then becomes admin |
| `set_admin` | Never asks for the current admin's signature |
| `transfer_shares` | Accepts a negative amount, which pulls shares out of the other account |
| `lock` | Keeps the lock in temporary storage, so it disappears when the entry expires |
| `quote_fee` | A decoy: the multiplication looks like an overflow, but `overflow-checks = true` makes it trap |

The first four are real bugs. The fifth is a typical false alarm, there to check that AuditDesk does not pay for a finding it cannot prove.

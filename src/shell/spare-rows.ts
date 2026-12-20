// KBOX-70: the relay scanner's list of spare values. Every row of `key_spares` that is not `proven` names a value file the vault may hold,
// whatever the row's status and whether or not its key still exists, so this reads rows and never keys.
import type { DatabaseSync } from 'node:sqlite';

export interface SpareRow {
  readonly keyref: string;
  readonly seq: number;
}

/** Every spare row not yet `proven`, across all keys, by key then `seq`. A row whose file is missing is still listed: the reader of the file skips it. */
export function liveSpareRows(db: DatabaseSync): readonly SpareRow[] {
  const rows = db.prepare("SELECT keyref, seq FROM key_spares WHERE status <> 'proven' ORDER BY keyref, seq").all() as unknown as SpareRow[];
  return rows.map((r) => ({ keyref: r.keyref, seq: r.seq }));
}

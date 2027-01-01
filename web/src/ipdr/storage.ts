/** Bytes on disk of one stored start or end, measured with 9 million rows of random servers. */
const ROW = 19
/** Room for merges and for the login history. */
const SPARE = 1.3

export const RECORDS = { both: 2, start: 1, blocks: 0 } as const
export type Kind = keyof typeof RECORDS

/** How much disk a log of this size needs, and how many records a second come in. */
export function storage(subscribers: number, each: number, days: number, kind: Kind) {
  // A block of ports is given out and returned a few times a day, whatever the traffic.
  const perDay = subscribers * (kind === 'blocks' ? 10 : each * RECORDS[kind])
  return { perSecond: perDay / 86_400, bytes: perDay * days * ROW * SPARE }
}

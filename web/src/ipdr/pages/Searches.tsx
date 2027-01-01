import { useInfiniteQuery } from '@tanstack/react-query'
import { Alert, Button, Card, PageHeader } from '../../design/components'
import { t } from '../../i18n'
import { errorText, keys, useIPDR, useMe } from '../client'
import type { Search } from '../types'
import { SearchTable } from '../view'

const PAGE = 100

/** Who looked up what, when and why. */
export function Searches() {
  const api = useIPDR()
  const me = useMe()
  const q = useInfiniteQuery({
    queryKey: [...keys.searches, 'all'],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      api.call<Search[] | null>('/searches', {
        query: { limit: PAGE, before: pageParam || undefined },
      }),
    getNextPageParam: (last) => (last?.length === PAGE ? last[PAGE - 1].created : undefined),
  })
  return (
    <div className="ipdr-stack">
      <PageHeader
        title={t('ipdr.nav.searches')}
        subtitle={t(me.admin ? 'ipdr.searches.allHelp' : 'ipdr.searches.ownHelp')}
      />
      {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
      <Card flush>
        <SearchTable searches={q.data?.pages.flatMap((p) => p ?? []) ?? []} loading={q.isLoading} />
      </Card>
      {q.hasNextPage && (
        <div>
          <Button disabled={q.isFetching} onClick={() => void q.fetchNextPage()}>
            {t('ipdr.more')}
          </Button>
        </div>
      )}
    </div>
  )
}

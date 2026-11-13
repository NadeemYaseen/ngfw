import { Card, PageHeader } from '../design/components'
import { t } from '../i18n'

/** Stand-in for pages delivered by later tasks. */
export function Placeholder({ title, task }: { title: string; task?: string }) {
  return (
    <>
      <PageHeader title={title} />
      <Card>
        <p>{t('common.placeholder')}</p>
        {task && (
          <p>
            Task: <code>{task}</code>
          </p>
        )}
      </Card>
    </>
  )
}

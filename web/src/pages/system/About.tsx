import { useQuery } from '@tanstack/react-query'
import { system } from '../../api/endpoints'
import { Card } from '../../design/components'
import { t } from '../../i18n'

/** Version and the third-party software and data the product uses (DOC-02). */
export function About() {
  const v = useQuery({ queryKey: ['system', 'version'], queryFn: system.version })
  return (
    <div className="gc-stack">
      <Card title={t('about.product')}>
        <dl className="gc-kv">
          <dt>{t('about.version')}</dt>
          <dd className="mono">{v.data?.version ?? '—'}</dd>
          <dt>{t('about.commit')}</dt>
          <dd className="mono">{v.data?.commit ?? '—'}</dd>
          <dt>{t('about.built')}</dt>
          <dd className="mono">{v.data?.build_date ?? '—'}</dd>
        </dl>
      </Card>
      <Card title={t('about.thirdParty')} subtitle={t('about.thirdPartyText')}>
        <a
          className="gc-btn gc-btn--secondary"
          href={system.noticesUrl}
          target="_blank"
          rel="noreferrer"
        >
          {t('about.notices')}
        </a>
      </Card>
      <Card title={t('about.data')}>
        <ul>
          <li>
            {t('about.dbip')}{' '}
            <a href="https://db-ip.com" target="_blank" rel="noreferrer">
              DB-IP
            </a>{' '}
            (
            <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noreferrer">
              CC BY 4.0
            </a>
            ).
          </li>
          <li>{t('about.feeds')}</li>
        </ul>
      </Card>
    </div>
  )
}

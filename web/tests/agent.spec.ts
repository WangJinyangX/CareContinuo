import { expect } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import { test, book, createSlot, get, loginInBrowser, post, runSql, signedIn, type Session } from './fixtures'

async function episode(owner: Session, text: string) {
  const directory = await (await get(owner, '/care-directory')).json()
  const response = await post(owner, '/episodes', { patientReference: 'DEMO-A', patientName: '患者甲',
    reference: `AI-${randomUUID()}`, careDate: new Date().toISOString().slice(0, 10) })
  expect(response.status()).toBe(201)
  const { id } = await response.json()
  expect((await post(owner, `/episodes/${id}/documents`, { title: '合成出院小结', text })).status()).toBe(201)
  return { id: id as number, reviewer: directory.reviewers[0].id as number }
}

async function job(owner: Session, id: number) {
  const requested = await post(owner, `/episodes/${id}/agent-jobs`)
  expect(requested.status()).toBe(202)
  const snapshot = await requested.json()
  return snapshot.id as number
}

async function state(owner: Session, id: number) {
  return (await get(owner, `/agent-jobs/${id}`)).json()
}

test('AC-05 and AC-09 Agent conflict cites both authorized documents and prevents publication', async ({ page }) => {
  const [owner, reviewer, otherPatient, otherStaff] = await Promise.all(['followup', 'doctor', 'patient-b', 'followup-b'].map(signedIn))
  const e = await episode(owner, '[conflict] 安排 2099-12-05 门诊复诊')
  expect((await post(owner, `/episodes/${e.id}/documents`, { title: '补充记录', text: '安排 2099-12-06 门诊复诊' })).status()).toBe(201)
  const jobId = await job(owner, e.id)
  const replay = await job(owner, e.id)
  expect(replay).toBe(jobId)
  for (const denied of [otherPatient, otherStaff]) {
    expect((await get(denied, `/agent-jobs/${jobId}`)).status()).toBe(404)
    expect((await post(denied, `/episodes/${e.id}/agent-jobs`)).status()).toBe(404)
  }
  await expect.poll(async () => (await state(owner, jobId)).status).toBe('CONFLICT')
  expect(await job(owner, e.id)).toBe(jobId)
  const result = await state(owner, jobId)
  expect(result.outcome.conflicts[0].references.map((item: { quote: string }) => item.quote)).toEqual([
    '[conflict] 安排 2099-12-05 门诊复诊', '安排 2099-12-06 门诊复诊',
  ])
  const task = (await (await post(owner, '/followups', { episodeId: e.id, reviewerId: e.reviewer, draft: {
    kind: 'PENDING_RESULT', title: '合成随访事项', instructions: '合成测试', dueAt: '2099-12-05T17:00:00+08:00',
    segmentIds: [], manualReference: '医护合成记录',
  } })).json()).id as number
  expect((await post(owner, `/followups/${task}/actions`, { version: 1, action: 'SUBMIT' })).status()).toBe(204)
  expect((await post(reviewer, `/followups/${task}/actions`, { version: 1, action: 'APPROVE' })).status()).toBe(204)
  expect((await post(reviewer, `/followups/${task}/actions`, { version: 1, action: 'DISPATCH' })).status()).toBe(409)
  expect(runSql(`select count(*) from outbox_event where episode_id = ${e.id};`)).toBe('0')

  await loginInBrowser(page, 'followup')
  await page.getByLabel('诊疗记录').selectOption(String(e.id))
  await expect(page.getByText('同一随访的复诊日期不一致')).toBeVisible()
  await page.getByRole('button', { name: '定位原文 · 安排 2099-12-06 门诊复诊' }).click()
  const source = page.getByRole('dialog', { name: '原文定位' })
  await expect(source).toContainText('补充记录 · 版本 1')
  await expect(source.locator('mark')).toHaveText('安排 2099-12-06 门诊复诊')
  await source.getByRole('button', { name: '关闭' }).click()
})

test('AC-06 a late result cannot replace new source and Agent failures preserve manual drafts', async () => {
  const owner = await signedIn('followup')
  const delayed = await episode(owner, '[delayed] 安排 2099-12-05 门诊复诊')
  const pending = await job(owner, delayed.id)
  await expect.poll(async () => (await state(owner, pending)).status).toBe('RUNNING')
  const doc = (await (await get(owner, `/episodes/${delayed.id}/documents`)).json())[0]
  expect((await post(owner, `/episodes/${delayed.id}/documents`, {
    documentId: doc.id, title: '合成出院小结', text: '更正后安排 2099-12-05 门诊复诊',
  })).status()).toBe(201)
  await expect.poll(() => runSql(`select status::text || ':' || (outcome is null)::text from agent_job where id = ${pending};`),
    { timeout: 12_000 }).toBe('STALE:true')
  expect(runSql(`select output_tokens from agent_model_attempt where job_id = ${pending};`)).toBe('20')
  const fresh = await job(owner, delayed.id)
  await expect.poll(async () => (await state(owner, fresh)).status).toBe('READY')
  expect((await state(owner, fresh)).outcome.candidates[0].references[0].quote).toContain('更正后')

  for (const [marker, code] of [['[timeout]', 'MODEL_TIMEOUT'], ['[unsupported]', 'MODEL_SOURCE_MISMATCH'],
    ['[wrong-date]', 'MODEL_DATE_MISMATCH']]) {
    const failed = await episode(owner, `${marker} 安排 2099-12-05 门诊复诊`)
    const requested = await job(owner, failed.id)
    await expect.poll(async () => (await state(owner, requested)).failureCode).toBe(code)
    expect(runSql(`select coalesce(output_tokens::text, 'unknown') from agent_model_attempt where job_id = ${requested};`))
      .toBe(marker === '[timeout]' ? 'unknown' : '20')
    expect((await post(owner, '/followups', { episodeId: failed.id, reviewerId: failed.reviewer,
      draft: { kind: 'PENDING_RESULT', title: '手工随访', instructions: '合成补录', dueAt: '2099-12-05T17:00:00+08:00',
        segmentIds: [], manualReference: '医护核对后补录' },
    })).status()).toBe(201)
  }
})

test('expired Agent completion leaves no outcome or conflict work', async () => {
  const owner = await signedIn('followup')
  const e = await episode(owner, '[delayed] [conflict] 安排 2099-12-05 门诊复诊')
  expect((await post(owner, '/episodes/' + e.id + '/documents', { title: '补充记录', text: '安排 2099-12-06 门诊复诊' })).status()).toBe(201)
  const id = await job(owner, e.id)
  await expect.poll(async () => (await state(owner, id)).status).toBe('RUNNING')
  runSql("update agent_job set expires_at = now() - interval '1 second' where id = " + id)
  await expect.poll(async () => (await state(owner, id)).status, { timeout: 12_000 }).toBe('FAILED')
  expect(await state(owner, id)).toMatchObject({ failureCode: 'MODEL_INTERRUPTED', outcome: null })
  expect(runSql(`select output_tokens from agent_model_attempt where job_id = ${id};`)).toBe('20')
  expect(runSql("select count(*) from work_item where kind = 'AGENT_CONFLICT' and object_id = " + id)).toBe('0')
})

test('empty extraction is a reusable result and draft decisions are counted once', async ({ page }) => {
  const [owner, other] = await Promise.all([signedIn('followup'), signedIn('followup-b')])
  const empty = await episode(owner, '[empty] 记录已归档。')
  const emptyJob = await job(owner, empty.id)
  await expect.poll(async () => (await state(owner, emptyJob)).status).toBe('NO_ACTION')
  expect(await job(owner, empty.id)).toBe(emptyJob)
  expect(runSql(`select count(*) from agent_model_attempt where job_id = ${emptyJob};`)).toBe('1')
  await loginInBrowser(page, 'followup')
  await page.getByLabel('诊疗记录').selectOption(String(empty.id))
  await expect(page.getByText('未提取到随访事项')).toBeVisible()

  const e = await episode(owner, '安排 2099-12-05 门诊复诊')
  const id = await job(owner, e.id)
  await expect.poll(async () => (await state(owner, id)).status).toBe('READY')
  const result = await state(owner, id)
  expect(result.outcome.attempt).toBeUndefined()
  const candidate = result.outcome.candidates[0]
  const origin = { jobId: id, candidateIndex: 0 }
  const path = `/episodes/${e.id}/agent-candidate-dismissals`
  expect((await post(other, path, origin)).status()).toBe(404)
  await page.reload()
  await page.getByLabel('诊疗记录').selectOption(String(e.id))
  await page.getByRole('button', { name: '填入草稿' }).click()
  await expect(page.getByLabel('事项标题')).toHaveValue(candidate.title)
  expect((await state(owner, id)).decisions).toBeNull()
  await page.getByLabel('诊疗记录').selectOption(String(empty.id))
  await expect(page.getByLabel('事项标题')).toHaveValue('')
  await page.getByLabel('诊疗记录').selectOption(String(e.id))
  await page.getByRole('button', { name: '不采用' }).click()
  await expect(page.getByText('明确不采用')).toBeVisible()
  const directory = await (await get(owner, '/care-directory')).json()
  const draft = { kind: 'REVISIT', title: candidate.title, instructions: candidate.instructions,
    dueAt: '2099-12-05T17:00:00+08:00', segmentIds: [candidate.references[0].segmentId],
    revisitFrom: candidate.dueDate, revisitTo: candidate.dueDate, revisitDepartmentId: directory.departments[0].id }
  const payload = { episodeId: e.id, reviewerId: e.reviewer, agentOrigin: origin, draft }
  expect((await post(owner, '/followups', { ...payload, agentOrigin: { ...origin, candidateIndex: 1 } })).status()).toBe(404)
  expect(runSql(`select count(*) from followup_task where episode_id = ${e.id};`)).toBe('0')
  const attempts = await Promise.all([post(owner, '/followups', payload), post(owner, '/followups', payload)])
  expect(attempts.map(response => response.status()).sort()).toEqual([201, 409])
  expect(runSql(`select count(*) from followup_task where episode_id = ${e.id};`)).toBe('1')
  expect((await post(owner, path, origin)).status()).toBe(204)
  expect((await state(owner, id)).decisions).toEqual({ 0: 'USED' })
  const taskId = (await attempts.find(response => response.ok())!.json()).id
  const taskPath = `/followups/${taskId}`
  expect((await (await get(owner, taskPath)).json()).agentOrigin).toEqual({
    ...origin, decision: 'USED', model: 'fixture', candidate,
  })
  expect((await post(owner, taskPath + '/draft', { version: 1, draft, agentOrigin: origin })).status()).toBe(409)
  expect((await post(owner, taskPath + '/draft', { version: 1, draft: { ...draft, title: '人工重新拟稿' } })).status()).toBe(204)
  expect(await (await get(owner, taskPath)).json()).toMatchObject({ version: 2, agentOrigin: null })
  expect(runSql(`select count(*) from agent_candidate_feedback f join followup_revision r on r.id = f.revision_id
    where f.job_id = ${id} and r.task_id = ${taskId};`)).toBe('1')
  const doc = (await (await get(owner, `/episodes/${e.id}/documents`)).json())[0]
  expect((await post(owner, `/episodes/${e.id}/documents`, { documentId: doc.id, title: '合成出院小结',
    text: '更正后安排 2099-12-05 门诊复诊' })).status()).toBe(201)
  expect((await post(owner, path, origin)).status()).toBe(409)
})

test('mobile Agent review compares one saved revision and limits access to the original candidate', async ({ page, browser }) => {
  const [owner, reviewer, patient, recipient] = await Promise.all(['followup', 'doctor', 'patient-a', 'followup-b'].map(signedIn))
  const quote = '安排 2099-12-05 门诊复诊'
  const e = await episode(owner, '[quoted] ' + quote)
  const jobId = await job(owner, e.id)
  await expect.poll(async () => (await state(owner, jobId)).status).toBe('READY')
  const candidate = (await state(owner, jobId)).outcome.candidates[0]
  const mobile = { width: 390, height: 844 }
  await page.setViewportSize(mobile)
  await loginInBrowser(page, 'followup')
  await page.getByLabel('诊疗记录').selectOption(String(e.id))
  const card = page.locator('[data-candidate-index="0"]')
  await expect(card).toContainText(candidate.dueDate)
  const fill = card.getByRole('button', { name: '填入草稿' })
  const title = page.getByLabel('事项标题')
  await title.fill('手工录入的安排')
  page.once('dialog', dialog => dialog.dismiss())
  await fill.click()
  await expect(title).toHaveValue('手工录入的安排')
  page.once('dialog', dialog => dialog.accept())
  await fill.click()
  await expect(title).toHaveValue(candidate.title)
  await expect(card).toContainText('已填入，待保存')
  await expect(card.getByRole('button', { name: '不采用' })).toHaveCount(0)
  const editedTitle = '人工核对后的复诊安排'
  await title.fill(editedTitle)
  await page.getByLabel('复诊科室').selectOption({ label: '全科门诊' })
  await page.getByLabel('完成期限（北京时间）').fill('2099-12-05T17:00')
  const saved = page.waitForResponse(response => response.request().method() === 'POST' && response.url().endsWith('/api/v1/followups'))
  await page.getByRole('button', { name: '保存随访草稿' }).click()
  const taskId = (await (await saved).json()).id
  await expect(card).toContainText('修改后采用')
  await expect(fill).toHaveCount(0)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(mobile.width)
  const detail = page.locator('.followup-detail')
  await detail.getByRole('button', { name: '提交审核' }).click()
  await expect(detail).toContainText('待审核')

  const path = `/followups/${taskId}`
  const origin = { jobId, candidateIndex: 0, model: 'fixture', decision: 'EDITED', candidate }
  expect((await (await get(reviewer, path)).json()).agentOrigin).toEqual(origin)
  const { tasks } = await (await get(reviewer, '/followups/page')).json()
  expect(tasks.find((item: { id: number }) => item.id === taskId).agentOrigin).toBeNull()
  const doctor = await browser.newPage({ viewport: mobile, isMobile: true, hasTouch: true })
  await loginInBrowser(doctor, 'doctor')
  await doctor.goto(`/workspace?followup=${taskId}`)
  const comparison = doctor.getByRole('region', { name: 'Agent 采纳对照' })
  await expect(comparison).toContainText('修改后采用')
  await expect(comparison).toContainText('fixture')
  await expect(comparison.getByText('重点核对', { exact: false })).toContainText('事项标题')
  const original = comparison.locator('section').filter({ hasText: 'Agent 原始候选' })
  const current = comparison.locator('section').filter({ hasText: '本版草稿' })
  await expect(original).toContainText(candidate.title)
  await expect(current).toContainText(editedTitle)
  expect(await doctor.evaluate(() => document.documentElement.scrollWidth)).toBe(mobile.width)
  await original.getByRole('button', { name: /定位原文/ }).click()
  const source = doctor.getByRole('dialog', { name: '原文定位' })
  await expect(source.locator('[aria-current="true"]')).toContainText('[quoted] ' + quote)
  await expect(source.locator('mark')).toHaveText(quote)
  await source.getByRole('button', { name: '关闭' }).click()
  await doctor.getByRole('button', { name: '审核通过', exact: true }).click()
  await doctor.getByRole('button', { name: '派发随访' }).click()
  await expect(doctor.locator('.followup-detail')).toContainText('已派发')
  await doctor.close()

  const published = await (await get(patient, path)).json()
  expect(published).toMatchObject({ title: editedTitle, agentOrigin: null, sources: [] })
  expect(JSON.stringify(published)).not.toContain(candidate.title)
  const choices = await (await get(owner, path + '/handoff-assignees')).json()
  const target = choices.find((item: { department: string; name: string }) => item.department === '康复门诊' && item.name === '周随访员')
  const invitation = await post(owner, path + '/handoffs', { version: 1, departmentId: target.departmentId, recipientId: target.id })
  expect(invitation.status()).toBe(201)
  const decision = `/followups/handoffs/${(await invitation.json()).id}/decision`
  expect((await post(recipient, decision, { action: 'ACCEPT' })).status()).toBe(204)
  expect((await (await get(recipient, path)).json()).agentOrigin).toBeNull()
  expect((await (await get(reviewer, path)).json()).agentOrigin).toEqual(origin)
  expect((await post(owner, `/episodes/${e.id}/documents`, { title: '补充资料', text: '合成更正。' })).status()).toBe(201)
  expect(await (await get(reviewer, path)).json()).toMatchObject({ needsReview: true, agentOrigin: null })
  // Do not leave this simulated correction in the shared patient's priority queue.
  expect((await post(recipient, path + '/actions', {
    action: 'CLOSE', version: 1, closureReason: 'WRONG_TASK', note: '合成审核回归结束',
  })).status()).toBe(204)
})

test('late Agent conflict pauses a due reminder until its reviewer records a resolution', async ({ page }) => {
  const [owner, reviewer, patient, ops] = await Promise.all(['followup', 'doctor', 'patient-a', 'operations'].map(signedIn))
  const e = await episode(owner, '[conflict] 第一项安排日期 2099-12-05')
  expect((await post(owner, '/episodes/' + e.id + '/documents', { title: '另一事项', text: '另一项安排日期 2099-12-06' })).status()).toBe(201)
  const created = await post(owner, '/followups', { episodeId: e.id, reviewerId: e.reviewer, draft: {
    kind: 'PENDING_RESULT', title: '检查报告', instructions: '请确认报告。', dueAt: '2099-12-07T17:00:00+08:00',
    segmentIds: [], manualReference: '医护合成记录',
  } })
  expect(created.status()).toBe(201)
  const { id } = await created.json()
  for (const [session, action] of [[owner, 'SUBMIT'], [reviewer, 'APPROVE'], [reviewer, 'DISPATCH']] as const) {
    expect((await post(session, '/followups/' + id + '/actions', { version: 1, action })).status()).toBe(204)
  }

  const jobId = await job(owner, e.id)
  await expect.poll(async () => (await state(owner, jobId)).status).toBe('CONFLICT')
  const event = Number(runSql("select id from outbox_event where kind = 'FOLLOWUP_DUE' and object_id = " + id))
  expect(event).toBeGreaterThan(0)
  runSql('update outbox_event set available_at = now() where id = ' + event)
  const booked = await book(patient, await createSlot(ops, 200))
  expect(booked.status()).toBe(201)
  const appointment = (await booked.json()).id
  // Delivery of a later event proves polling continued while the reminder was paused.
  await expect.poll(async () => (await (await get(patient, '/inbox')).json()).some(
    (item: { kind: string; objectId: number }) => item.kind === 'APPOINTMENT_BOOKED' && item.objectId === appointment,
  )).toBe(true)
  expect(runSql('select state from outbox_event where id = ' + event)).toBe('PENDING')
  expect(runSql('select count(*) from inbox_message where event_id = ' + event)).toBe('0')

  const resolvePath = '/agent-jobs/' + jobId + '/resolve-conflict'
  expect((await post(owner, resolvePath, { reason: '未获得审核权限' })).status()).toBe(404)
  await loginInBrowser(page, 'doctor')
  await page.locator('[data-followup-id="' + id + '"]').getByRole('button', { name: '查看随访' }).click()
  const panel = page.locator('.followup-detail')
  const reason = '两条引用属于不同事项，核实为模型误报'
  await panel.getByLabel('误报处理依据').fill(reason)
  await panel.getByRole('button', { name: '解除误报' }).click()
  await expect(panel.getByText('误报已解除')).toBeVisible()
  await expect.poll(() => runSql('select count(*) from inbox_message where event_id = ' + event)).toBe('1')
  expect(runSql('select state from outbox_event where id = ' + event)).toBe('SENT')
  expect((await post(reviewer, resolvePath, { reason })).status()).toBe(409)
  expect((await (await get(owner, '/work-items')).json())).toEqual(expect.arrayContaining([
    expect.objectContaining({ kind: 'AGENT_CONFLICT', objectId: jobId, status: 'DONE', resolution: reason }),
  ]))
})

test('duplicate quote occurrences retain document identity and do not approve a candidate', async ({ page }) => {
  const owner = await signedIn('followup')
  const quote = '安排 2099-12-05 门诊复诊'
  const e = await episode(owner, '[repeat] 旧记录：' + quote + '。新说明：' + quote + '。')
  expect((await post(owner, `/episodes/${e.id}/documents`, {
    title: '合成出院小结', text: '同名资料独有前文：' + quote + '。',
  })).status()).toBe(201)
  const jobId = await job(owner, e.id)
  await expect.poll(async () => (await state(owner, jobId)).status).toBe('READY')
  const refs = (await state(owner, jobId)).outcome.candidates[0].references as {segmentId: number; quote: string}[]
  expect(refs.map(r => r.quote)).toEqual([quote, quote])
  const [context, second] = await Promise.all(refs.map(async ref =>
    (await get(owner, `/episodes/${e.id}/segments/${ref.segmentId}/context`)).json()))
  const documents = await (await get(owner, `/episodes/${e.id}/documents`)).json()
  expect(documents).toHaveLength(2)
  expect(documents.every((doc: {title: string}) => doc.title === '合成出院小结')).toBe(true)
  expect(new Set(documents.map((doc: {versionId: number}) => doc.versionId)).size).toBe(2)
  expect([context.target.versionId, second.target.versionId]).toEqual(documents.map((doc: {versionId: number}) => doc.versionId))
  const outsider = await signedIn('followup-b')
  for (const item of [context, second]) {
    expect((await get(outsider, `/episodes/${e.id}/segments/${item.target.id}/context`)).status()).toBe(404)
    expect((await get(outsider, `/episodes/${e.id}/versions/${item.target.versionId}/download`)).status()).toBe(404)
  }
  await loginInBrowser(page, 'followup')
  await page.getByLabel('诊疗记录').selectOption(String(e.id))
  await page.getByRole('button', { name: '定位原文 · ' + quote }).first().click()
  const view = page.getByRole('dialog', { name: '原文定位' })
  await expect(view).toContainText('资料版本编号 ' + context.target.versionId)
  await expect(view.getByRole('link', {name:'下载该版本原件'})).toHaveAttribute('href',
    `/api/v1/episodes/${e.id}/versions/${context.target.versionId}/download`)
  await expect(view.getByRole('status')).toContainText('第 1 / 2 处')
  await expect(view.getByRole('button', {name: '上一处'})).toBeDisabled()
  await expect(view.locator('mark')).toHaveText(quote)
  await view.getByRole('button', { name: '下一处' }).click()
  await expect(view.getByRole('status')).toContainText('第 2 / 2 处')
  expect(await view.locator('mark').evaluate(mark => mark.previousSibling?.textContent)).toContain('新说明：')
  await expect(view.getByRole('button', {name: '下一处'})).toBeDisabled()
  await view.getByRole('button', { name: '上一处' }).click()
  await expect(view.getByRole('status')).toContainText('第 1 / 2 处')
  await expect(view).not.toContainText('同名资料独有前文')
  await view.getByRole('button', { name: '关闭' }).click()
  await page.getByRole('button', { name: '定位原文 · ' + quote }).nth(1).click()
  await expect(view).toContainText('资料版本编号 ' + second.target.versionId)
  await expect(view).toContainText('同名资料独有前文')
  await expect(view).not.toContainText('新说明：')
  await expect(view.getByRole('status')).toContainText('命中 1 处')
  await expect(view.getByRole('link', { name:'下载该版本原件' })).toHaveAttribute('href',
    `/api/v1/episodes/${e.id}/versions/${second.target.versionId}/download`)
  await view.getByRole('button', { name:'关闭' }).click()
  expect((await state(owner, jobId)).decisions).toBeNull()
  expect(runSql(`select count(*) from followup_task where episode_id = ${e.id}`)).toBe('0')
  expect(runSql(`select count(*) from outbox_event where episode_id = ${e.id}`)).toBe('0')
  expect((await post(owner, `/episodes/${e.id}/documents`, { documentId: documents[0].id,
    title:'合成出院小结', text:'[repeat] 更正后唯一现场：' + quote + '。' })).status()).toBe(201)
  const refreshed = await job(owner, e.id)
  await expect.poll(async () => (await state(owner, refreshed)).status).toBe('READY')
  const updated = (await state(owner, refreshed)).outcome.candidates[0].references as {segmentId:number}[]
  const versions = await Promise.all(updated.map(async ref =>
    (await (await get(owner, `/episodes/${e.id}/segments/${ref.segmentId}/context`)).json()).target.versionId))
  expect(versions[0]).not.toBe(context.target.versionId)
  expect(versions[1]).toBe(second.target.versionId)
})

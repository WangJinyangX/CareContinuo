import { expect } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import { test, book, createSlot, get, loginInBrowser, post, runSql, seedBookedAppointment, signedIn } from './fixtures'

test('AC-02 final seat is allocated once and the winning request replays', async () => {
  const [ops, first, second] = await Promise.all(['operations', 'patient-a', 'patient-b'].map(signedIn))
  const contract = await get(ops, '/openapi')
  expect(contract.status()).toBe(200)
  expect((await contract.json()).paths['/api/v1/appointments'].post).toBeDefined()
  const slot = await createSlot(ops, 90)
  const key = randomUUID()
  const responses = await Promise.all([book(first, slot, key), book(second, slot, key)])
  expect(responses.map((response) => response.status()).sort()).toEqual([201, 409])
  const winner = responses[0].ok() ? first : second
  const loser = responses[0].ok() ? second : first
  const result = await responses.find((response) => response.ok())!.json()
  expect(await (await book(winner, slot, key)).json()).toEqual(result)
  expect((await get(loser, `/appointments/${result.id}`)).status()).toBe(404)
  const slots = (await (await get(ops, '/schedule')).json()).slots
  expect(slots.find((item: { id: number }) => item.id === slot).remaining).toBe(0)

  const multiple = await createSlot(ops, 95, 2)
  const ownRequests = await Promise.all([book(winner, multiple), book(winner, multiple)])
  expect(ownRequests.map((response) => response.status()).sort()).toEqual([201, 409])
  expect((await book(winner, multiple, key)).status()).toBe(409)
})

test('AC-03 rescheduling rolls back and patient/doctor can check in and complete', async ({ browser }) => {
  const [ops, patient, peer, doctor] = await Promise.all(['operations', 'patient-a', 'patient-b', 'doctor'].map(signedIn))
  const original = await createSlot(ops, 105)
  const occupied = await createSlot(ops, 110)
  const replacement = await createSlot(ops, 115)
  const first = await (await book(patient, original)).json()
  expect((await book(peer, occupied)).status()).toBe(201)
  expect((await post(patient, `/appointments/${first.id}/reschedule`, { slotId: occupied }, randomUUID())).status()).toBe(409)
  expect((await (await get(patient, `/appointments/${first.id}`)).json()).status).toBe('BOOKED')
  expect((await book(peer, original)).status()).toBe(409)

  const move = randomUUID()
  const moved = await (await post(patient, `/appointments/${first.id}/reschedule`, { slotId: replacement }, move)).json()
  expect(moved.status).toBe('BOOKED')
  expect(await (await post(patient, `/appointments/${first.id}/reschedule`, { slotId: replacement }, move)).json()).toEqual(moved)
  expect((await book(peer, original)).status()).toBe(201)
  expect((await post(patient, `/appointments/${moved.id}/check-in`)).status()).toBe(409)
  expect((await post(doctor, `/appointments/${moved.id}/start`)).status()).toBe(409)
  const cancel = randomUUID()
  for (let i = 0; i < 2; i++) expect((await post(patient, `/appointments/${moved.id}/cancel`, undefined, cancel)).status()).toBe(200)
  expect((await book(peer, replacement)).status()).toBe(201)

  const checkIn = seedBookedAppointment(3)
  const patientPage = await browser.newPage()
  await loginInBrowser(patientPage, 'patient-a')
  const patientRow = patientPage.locator(`[data-appointment-id="${checkIn}"]`)
  await expect(patientRow).toContainText('现在可以签到')
  await expect(patientRow).toContainText('已截止')
  await expect(patientRow.getByRole('button', { name: '改约', exact: true })).toBeDisabled()
  await expect(patientRow.getByRole('button', { name: '取消预约', exact: true })).toBeDisabled()
  await patientRow.getByRole('button', { name: '签到', exact: true }).click()
  await expect(patientRow).toContainText('已签到')
  await patientPage.close()

  const doctorPage = await browser.newPage()
  await loginInBrowser(doctorPage, 'doctor')
  const doctorRow = doctorPage.locator(`[data-appointment-id="${checkIn}"]`)
  await doctorRow.getByRole('button', { name: '开始接诊' }).click()
  await doctorRow.getByRole('button', { name: '录入接诊结果' }).click()
  await doctorRow.getByLabel('模拟接诊记录').fill('合成门诊接诊记录')
  await doctorRow.getByLabel('复诊安排').fill('由医护核实复诊日期')
  await doctorRow.getByRole('button', { name: '确认完成' }).click()
  await expect(doctorRow).toContainText('已完成')
  await doctorPage.close()

  const missed = seedBookedAppointment(-20)
  await expect.poll(async () => (await (await get(patient, `/appointments/${missed}`)).json()).status,
    { timeout: 12_000 }).toBe('NO_SHOW')
  expect((await post(peer, `/appointments/${missed}/correct-attendance`, { reason: '越权' })).status()).toBe(404)
  expect((await post(doctor, `/appointments/${missed}/correct-attendance`, { reason: '核实患者已到诊' })).status()).toBe(204)
  expect(runSql(`select count(*) from appointment_action where appointment_id = ${missed} and reason is not null;`)).toBe('1')
})

test('AC-03 doctor sees checked-in patients before 101 future visits and can page through a shared slot', async ({ page }) => {
  const [operations, patient, doctor] = await Promise.all(['operations', 'patient-a', 'doctor'].map(signedIn))
  const slot = await createSlot(operations, 60 * 24 * 180, 101)
  const prefix = '接诊分页-' + randomUUID().slice(0, 8)
  runSql(`
    with people as (
      insert into patient(reference, display_name)
        select '${prefix}-' || number, '${prefix}-' || number from generate_series(1, 101) number returning id
    )
    insert into appointment(patient_id, slot_id, status) select id, ${slot}, 'BOOKED' from people;
    update schedule_slot set remaining = 0 where id = ${slot};
  `)
  const checkIn = seedBookedAppointment(4)
  expect((await post(patient, `/appointments/${checkIn}/check-in`)).status()).toBe(204)
  const path = '/appointments/consultations'
  expect((await get(operations, path)).status()).toBe(404)
  expect((await get(patient, path)).status()).toBe(404)
  expect((await get(doctor, path + '?afterId=1')).status()).toBe(400)
  await loginInBrowser(page, 'doctor')
  const queue = page.getByRole('region', { name: '接诊列表' })
  const current = queue.locator(`[data-appointment-id="${checkIn}"]`)
  await expect(current.getByRole('button', { name: '开始接诊' })).toBeVisible()
  await current.getByRole('button', { name: '开始接诊' }).click()
  await expect(current.getByRole('button', { name: '录入接诊结果' })).toBeVisible()
  const appointments = queue.locator('[data-appointment-id]')
  const more = queue.getByRole('button', { name: '载入更多接诊记录' })
  await queue.getByLabel('接诊状态').selectOption('BOOKED')
  await expect(current).toHaveCount(0)
  await expect(appointments).toHaveCount(50)
  while (await more.isVisible()) {
    const count = await appointments.count()
    await more.click()
    await expect(appointments.nth(count)).toBeAttached()
  }
  const seen = await appointments.filter({ hasText: prefix }).evaluateAll(rows =>
    rows.map(row => Number(row.getAttribute('data-appointment-id'))))
  expect(seen).toHaveLength(101)
  expect(new Set(seen).size).toBe(101)
})

test('AC-04 stopping an active schedule includes previously confirmed reservations', async ({ page }) => {
  const [ops, patient, peer] = await Promise.all(['operations', 'patient-a', 'patient-b'].map(signedIn))
  const slot = await createSlot(ops, 130, 2)
  const one = await (await book(patient, slot)).json()
  const [stop, competing] = await Promise.all([
    post(ops, `/schedule-slots/${slot}/stop`, { reason: '合成停诊演示' }), book(peer, slot),
  ])
  expect(stop.status()).toBe(204)
  expect([201, 409]).toContain(competing.status())
  expect((await book(peer, slot)).status()).toBe(409)
  const affected = await (await get(ops, '/appointments')).json()
  expect(affected.find((item: { id: number }) => item.id === one.id).status).toBe('STOPPED')
  if (competing.ok()) {
    const two = await competing.json()
    expect(affected.find((item: { id: number }) => item.id === two.id).status).toBe('STOPPED')
  }
  const work = await (await get(ops, '/work-items')).json()
  expect(work).toEqual(expect.arrayContaining([expect.objectContaining({ kind: 'STOPPED_APPOINTMENT', objectId: one.id })]))
  await expect.poll(async () => (await (await get(patient, '/inbox')).json()).some(
    (item: { kind: string; objectId: number; readAt: string | null }) => item.objectId === one.id && item.kind === 'APPOINTMENT_STOPPED' && !item.readAt,
  )).toBeTruthy()

  await loginInBrowser(page, 'operations')
  await expect(page.getByRole('heading', { name: '排班与放号' })).toBeVisible()
  await expect(page.getByRole('heading', { name: '停诊影响记录' })).toBeVisible()
  await expect(page.locator(`[data-appointment-id="${one.id}"]`)).toContainText('合成停诊演示')
})

test('stopped appointment queue pages past one hundred affected patients', async () => {
  const operations = await signedIn('operations')
  const slot = await createSlot(operations, 60 * 24 * 90, 101)
  const prefix = 'STOP-' + randomUUID()
  runSql(`
    with people as (
      insert into patient(reference, display_name)
        select '${prefix}-' || number, '${prefix}-' || number from generate_series(1, 101) number returning id
    )
    insert into appointment(patient_id, slot_id, status) select id, ${slot}, 'BOOKED' from people;
    update schedule_slot set remaining = 0 where id = ${slot};
  `)
  expect((await post(operations, `/schedule-slots/${slot}/stop`, { reason: '合成分页验收' })).status()).toBe(204)
  const seen: number[] = []
  let path = '/appointments/stopped/page'
  for (let pageNumber = 0; pageNumber < 5; pageNumber++) {
    const response = await get(operations, path)
    expect(response.ok()).toBe(true)
    const { rows, nextCursor } = await response.json()
    seen.push(...rows.filter((row: { patientName: string }) => row.patientName.startsWith(prefix)).map((row: { id: number }) => row.id))
    if (!nextCursor) break
    path = '/appointments/stopped/page?' + new URLSearchParams({ afterStart: nextCursor.startsAt, afterId: String(nextCursor.id) })
  }
  expect(seen).toHaveLength(101)
  expect(new Set(seen).size).toBe(101)
  runSql(`delete from work_item where kind = 'STOPPED_APPOINTMENT' and object_id in (${seen.join(',')});`)
})

test('operator can publish an appointment slot from the workspace', async ({ page }) => {
  const scheduleReady = Promise.withResolvers<void>()
  await page.route('**/api/v1/schedule', async (route) => {
    await scheduleReady.promise
    await route.continue()
  })
  const publish = page.getByRole('button', { name: '开放号源' })
  try {
    await loginInBrowser(page, 'operations')
    await expect(publish).toBeDisabled()
  } finally {
    scheduleReady.resolve()
  }
  const shanghaiClock = Date.now() + 8 * 3_600_000 + Math.floor(Math.random() * 300) * 60_000
  const localInput = (hours: number) => new Date(shanghaiClock + hours * 3_600_000).toISOString().slice(0, 16)
  await page.getByLabel('开始时间（北京时间）').fill(localInput(24))
  await page.getByLabel('结束时间（北京时间）').fill(localInput(25))
  await page.getByLabel('号源数量').fill('3')
  await publish.click()
  await expect(page.getByRole('status').filter({ hasText: '号源已开放。' })).toBeVisible()
})

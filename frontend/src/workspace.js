const PAGE_SIZE = 100;

function validatePage(page, path) {
  if (!page || !Array.isArray(page.items) || !Number.isInteger(page.total)) {
    throw new Error(`Unexpected response while loading ${path}`);
  }
  return page;
}

async function getPage(getJson, path, limit, offset) {
  return validatePage(
    await getJson(`${path}?limit=${limit}&offset=${offset}`),
    path,
  );
}

async function getAllItems(getJson, path, limit = PAGE_SIZE) {
  const firstPage = await getPage(getJson, path, limit, 0);
  const items = [...firstPage.items];
  for (let offset = items.length; offset < firstPage.total; offset += limit) {
    const page = await getPage(getJson, path, limit, offset);
    if (!page.items.length) {
      throw new Error(`Incomplete response while loading ${path}`);
    }
    items.push(...page.items);
  }
  return items;
}

async function getLatestScans(getJson, api) {
  const path = `/apis/${api.id}/scans`;
  const firstPage = await getPage(getJson, path, PAGE_SIZE, 0);
  const offset = Math.max(0, firstPage.total - PAGE_SIZE);
  const page = offset
    ? await getPage(getJson, path, PAGE_SIZE, offset)
    : firstPage;

  return {
    total: firstPage.total,
    items: page.items.map((scan) => ({
      ...scan,
      apiName: api.name,
      projectName: api.projectName,
    })),
  };
}

export async function loadWorkspace({ getJson }) {
  const projects = await getAllItems(getJson, "/projects");
  const apiGroups = await Promise.all(
    projects.map(async (project) => ({
      project,
      apis: await getAllItems(getJson, `/projects/${project.id}/apis`),
    })),
  );
  const apis = apiGroups.flatMap(({ project, apis: projectApis }) =>
    projectApis.map((api) => ({ ...api, projectName: project.name })),
  );
  const scanGroups = await Promise.all(apis.map((api) => getLatestScans(getJson, api)));
  const scans = scanGroups.flatMap((group) => group.items).sort(
    (left, right) => Date.parse(right.created_at) - Date.parse(left.created_at),
  );

  return {
    projects,
    apis,
    scans,
    totalScans: scanGroups.reduce((total, group) => total + group.total, 0),
  };
}

export async function getAllCollectionItems({ getJson }, path, limit = 500) {
  return getAllItems(getJson, path, limit);
}

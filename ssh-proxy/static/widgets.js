const API_BASE = '';  // Same origin
        let currentProject = null;
        let topology = null;
        let widgets = [];

        function escapeHtml(value) {
            return String(value ?? '').replace(/[&<>"']/g, character => ({
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#39;',
            })[character]);
        }

        // Load projects on page load
        async function loadProjects() {
            try {
                const resp = await fetch(`${API_BASE}/api/projects`);
                const data = await resp.json();

                const select = document.getElementById('projectSelect');
                select.innerHTML = '<option value="">Select a project...</option>';

                // Sort: opened first, then by name
                data.projects.sort((a, b) => {
                    if (a.status === 'opened' && b.status !== 'opened') return -1;
                    if (b.status === 'opened' && a.status !== 'opened') return 1;
                    return a.name.localeCompare(b.name);
                });

                data.projects.forEach(p => {
                    const opt = document.createElement('option');
                    opt.value = p.project_id;
                    opt.textContent = p.name + (p.status === 'opened' ? ' (open)' : '');
                    select.appendChild(opt);
                });

                // Auto-select opened project
                const opened = data.projects.find(p => p.status === 'opened');
                if (opened) {
                    select.value = opened.project_id;
                    loadTopology();
                }
            } catch (err) {
                showStatus('Failed to load projects: ' + err.message, 'error');
            }
        }

        // Load topology for selected project
        async function loadTopology() {
            const projectId = document.getElementById('projectSelect').value;
            if (!projectId) {
                document.getElementById('linksContainer').innerHTML =
                    '<div class="empty">Select a project to view links</div>';
                return;
            }

            currentProject = projectId;
            document.getElementById('linksContainer').innerHTML =
                '<div class="loading">Loading...</div>';

            try {
                const [topoResp, widgetsResp] = await Promise.all([
                    fetch(`${API_BASE}/api/topology/${encodeURIComponent(projectId)}`),
                    fetch(`${API_BASE}/api/widgets`)
                ]);

                topology = await topoResp.json();
                const widgetsData = await widgetsResp.json();
                widgets = widgetsData.widgets || [];

                renderLinks();
                renderWidgets();
            } catch (err) {
                showStatus('Failed to load topology: ' + err.message, 'error');
            }
        }

        // Get node name by ID
        function getNodeName(nodeId) {
            const node = topology.nodes.find(n => n.node_id === nodeId);
            return node ? node.name : 'Unknown';
        }

        // Check if link has widget
        function getLinkWidget(linkId) {
            return widgets.find(w => w.link_id === linkId);
        }

        // Render links table
        function renderLinks() {
            const container = document.getElementById('linksContainer');

            if (!topology.links || topology.links.length === 0) {
                container.innerHTML = '<div class="empty">No links in this project</div>';
                return;
            }

            let html = `
                <table class="links-table">
                    <thead>
                        <tr>
                            <th>Link</th>
                            <th>Inverse</th>
                            <th>Type</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
            `;

            topology.links.forEach(link => {
                const widget = getLinkWidget(link.link_id);
                const hasWidget = !!widget;

                const nodeA = link.nodes[0];
                const nodeB = link.nodes[1];
                const nameA = getNodeName(nodeA.node_id);
                const nameB = getNodeName(nodeB.node_id);

                html += `
                    <tr data-link-id="${escapeHtml(link.link_id)}">
                        <td class="link-nodes">
                            ${hasWidget ? '<span class="has-widget"></span>' : ''}
                            <span class="node-name">${escapeHtml(nameA)}</span>
                            <span class="port-info">(${escapeHtml(nodeA.adapter_number)}/${escapeHtml(nodeA.port_number)})</span>
                            &rarr;
                            <span class="node-name">${escapeHtml(nameB)}</span>
                            <span class="port-info">(${escapeHtml(nodeB.adapter_number)}/${escapeHtml(nodeB.port_number)})</span>
                        </td>
                        <td>
                            <label class="inverse-toggle" title="Show from ${escapeHtml(nameB)}'s perspective">
                                <input type="checkbox"
                                       id="inv-${escapeHtml(link.link_id)}"
                                       ${widget?.inverse ? 'checked' : ''}>
                                <span>${escapeHtml(nameB)}</span>
                            </label>
                        </td>
                        <td>
                            <select class="chart-select" id="type-${escapeHtml(link.link_id)}">
                                <option value="bar" ${widget?.chart_type !== 'timeseries' ? 'selected' : ''}>Bar</option>
                                <option value="timeseries" ${widget?.chart_type === 'timeseries' ? 'selected' : ''}>Graph</option>
                            </select>
                        </td>
                        <td>
                            ${hasWidget ? `
                                <button class="btn btn-update" data-action="update" data-widget-id="${escapeHtml(widget.widget_id)}" data-link-id="${escapeHtml(link.link_id)}">Update</button>
                                <button class="btn btn-delete" data-action="delete" data-widget-id="${escapeHtml(widget.widget_id)}">Delete</button>
                            ` : `
                                <button class="btn btn-create" data-action="create" data-link-id="${escapeHtml(link.link_id)}">Create</button>
                            `}
                        </td>
                    </tr>
                `;
            });

            html += '</tbody></table>';
            container.innerHTML = html;
        }

        // Render widgets list
        function renderWidgets() {
            const container = document.getElementById('widgetsContainer');

            // Filter widgets for current project
            const projectWidgets = widgets.filter(w => w.project_id === currentProject);

            if (projectWidgets.length === 0) {
                container.innerHTML = '<div class="empty">No active widgets in this project</div>';
                return;
            }

            let html = '';
            projectWidgets.forEach(w => {
                const link = topology.links.find(l => l.link_id === w.link_id);
                let linkDesc = w.link_id.substring(0, 8) + '...';
                if (link) {
                    const nameA = getNodeName(link.nodes[0].node_id);
                    const nameB = getNodeName(link.nodes[1].node_id);
                    linkDesc = `${nameA} - ${nameB}`;
                }

                html += `
                    <div class="widget-item">
                        <div class="widget-info">
                            <span class="widget-link">${escapeHtml(linkDesc)}</span>
                            <span class="widget-type">${escapeHtml(w.chart_type)}</span>
                            ${w.inverse ? '<span class="widget-inverse">inverse</span>' : ''}
                        </div>
                        <div>
                            <button class="btn btn-delete" data-action="delete" data-widget-id="${escapeHtml(w.widget_id)}">Delete</button>
                        </div>
                    </div>
                `;
            });

            container.innerHTML = html;
        }

        // Create widget
        async function createWidget(linkId) {
            const inverse = document.getElementById(`inv-${linkId}`).checked;
            const chartType = document.getElementById(`type-${linkId}`).value;

            try {
                const resp = await fetch(`${API_BASE}/api/widgets`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        action: 'create',
                        link_id: linkId,
                        project_id: currentProject,
                        inverse: inverse,
                        chart_type: chartType
                    })
                });

                const data = await resp.json();
                if (data.success) {
                    showStatus('Widget created', 'success');
                    loadTopology();  // Refresh
                } else {
                    showStatus('Failed: ' + (data.error || 'Unknown error'), 'error');
                }
            } catch (err) {
                showStatus('Error: ' + err.message, 'error');
            }
        }

        // Update widget
        async function updateWidget(widgetId, linkId) {
            const inverse = document.getElementById(`inv-${linkId}`).checked;
            const chartType = document.getElementById(`type-${linkId}`).value;

            try {
                const resp = await fetch(`${API_BASE}/api/widgets`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        action: 'update',
                        widget_id: widgetId,
                        inverse: inverse,
                        chart_type: chartType
                    })
                });

                const data = await resp.json();
                if (data.success) {
                    showStatus('Widget updated', 'success');
                    loadTopology();  // Refresh
                } else {
                    showStatus('Failed: ' + (data.error || 'Unknown error'), 'error');
                }
            } catch (err) {
                showStatus('Error: ' + err.message, 'error');
            }
        }

        // Delete widget
        async function deleteWidget(widgetId) {
            if (!confirm('Delete this widget?')) return;

            try {
                const resp = await fetch(`${API_BASE}/api/widgets`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        action: 'delete',
                        widget_id: widgetId
                    })
                });

                const data = await resp.json();
                if (data.success) {
                    showStatus('Widget deleted', 'success');
                    loadTopology();  // Refresh
                } else {
                    showStatus('Failed: ' + (data.error || 'Unknown error'), 'error');
                }
            } catch (err) {
                showStatus('Error: ' + err.message, 'error');
            }
        }

        // Show status message
        function showStatus(message, type) {
            const el = document.getElementById('status');
            el.textContent = message;
            el.className = `status ${type} show`;
            setTimeout(() => el.classList.remove('show'), 3000);
        }

        // Load version from API
        async function loadVersion() {
            try {
                const resp = await fetch(`${API_BASE}/version`);
                const data = await resp.json();
                document.getElementById('version').textContent = 'v' + data.version;
            } catch (err) {
                document.getElementById('version').textContent = '?';
            }
        }

        document.getElementById('projectSelect').addEventListener('change', loadTopology);
        document.addEventListener('click', event => {
            if (!(event.target instanceof Element)) return;
            const button = event.target.closest('button[data-action]');
            if (!button) return;

            const action = button.dataset.action;
            if (action === 'create' && button.dataset.linkId) {
                createWidget(button.dataset.linkId);
            } else if (action === 'update' && button.dataset.widgetId && button.dataset.linkId) {
                updateWidget(button.dataset.widgetId, button.dataset.linkId);
            } else if (action === 'delete' && button.dataset.widgetId) {
                deleteWidget(button.dataset.widgetId);
            }
        });

        // Initialize
        loadVersion();
        loadProjects();

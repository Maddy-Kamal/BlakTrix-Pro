/* BlakTrix Pro v3 - Main JS */

function runAttack(btn) {
    var id = btn.dataset.id;
    var cat = btn.dataset.cat;
    var target = document.getElementById('param-target') ? document.getElementById('param-target').value : '';
    var payload = document.getElementById('param-payload') ? document.getElementById('param-payload').value : '';
    var outputSection = document.getElementById('output-section');
    var outputDisplay = document.getElementById('output-display');
    
    outputSection.style.display = 'block';
    outputDisplay.textContent = 'Running ' + cat + '/' + id + '...\n';
    btn.disabled = true;
    btn.textContent = 'Running...';
    
    fetch('/api/run', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({cat: cat, id: id, target: target, payload: payload})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.success) {
            outputDisplay.textContent += '\n' + JSON.stringify(data.data, null, 2);
        } else {
            outputDisplay.textContent += '\nError: ' + (data.error || 'Unknown error');
        }
    })
    .catch(function(err) {
        outputDisplay.textContent += '\nRequest failed: ' + err.message;
    })
    .finally(function() {
        btn.disabled = false;
        btn.textContent = 'Execute Simulation';
    });
}

document.addEventListener('DOMContentLoaded', function() {
    var runBtns = document.querySelectorAll('.btn-run');
    runBtns.forEach(function(btn) {
        btn.addEventListener('click', function() { runAttack(this); });
    });
});


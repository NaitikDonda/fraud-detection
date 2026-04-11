/**
 * PayGuard - AI-Powered Secure Payment App
 * PS-401: Secure & Privacy-Preserving Digital Transaction Systems
 */

// API Configuration
const API_BASE_URL = 'http://127.0.0.1:5002';

// Firebase Configuration
const firebaseConfig = {
    apiKey: "AIzaSyDugp66Vl6ryS-C531dErsnzylZRtHWjJw",
    authDomain: "fraud-detection-57b8c.firebaseapp.com",
    projectId: "fraud-detection-57b8c",
    storageBucket: "fraud-detection-57b8c.firebasestorage.app",
    messagingSenderId: "1059234526746",
    appId: "1:1059234526746:web:2420b1b0abd9a43e5003a3",
    measurementId: "G-7B5BSXVMK3"
};

// Initialize Firebase
firebase.initializeApp(firebaseConfig);
const auth = firebase.auth();
const db = firebase.firestore();

// App State
let currentUser = {
    uid: null,
    email: null,
    upiId: null,
    balance: 50000,
    name: 'User',
    pin: localStorage.getItem('payguard_pin') || null,
    phone: '****7890',
    isSuspended: false
};

let pendingTransaction = null;
let pinVerificationCallback = null;
let currentOTP = null;
let otpTimerInterval = null;
let transactionHistory = []; // Will be loaded per-user
let trustedContacts = new Set(); // Trusted contacts for current user
let currentTrustScore = 50; // Digital Identity Score (0-100)
let screenShareIndicators = {
    visibilityChanges: 0,
    focusLossCount: 0,
    tabSwitches: 0,
    lastFocusTime: Date.now()
};
let pendingEmergencyCancel = null; // For emergency cancel feature


// Known Scammer IDs (Demo Blacklist)
const BLACKLISTED_IDS = [
    'scammer@upi', 'fraud@upi', 'fake@upi', 'hacker@upi',
    'C999999999', 'C888888888', 'M999999999'
];

// Dynamic user contacts - will be populated from transaction history
let userContacts = [];

// Helper function to get user-specific history key
function getUserHistoryKey() {
    return currentUser && currentUser.upiId ? `payguard_history_${currentUser.upiId}` : 'payguard_history';
}

// Load transaction history for current user
function loadTransactionHistory() {
    const key = getUserHistoryKey();
    transactionHistory = JSON.parse(localStorage.getItem(key)) || [];
    console.log(`[History] Loaded ${transactionHistory.length} local transactions for ${currentUser?.upiId || 'unknown'}`);
}

// Load ALL transactions from Firestore where user is sender OR receiver
async function loadTransactionsFromFirestore() {
    if (!currentUser?.upiId) return;
    
    try {
        console.log(`[Firestore] Loading transactions for ${currentUser.upiId}...`);
        
        // Query 1: Where user is sender (no orderBy to avoid index requirement)
        const sentQuery = await db.collection('transactions')
            .where('sender_id', '==', currentUser.upiId)
            .limit(100)
            .get();
        
        // Query 2: Where user is receiver (no orderBy to avoid index requirement)
        const receivedQuery = await db.collection('transactions')
            .where('receiver_id', '==', currentUser.upiId)
            .limit(100)
            .get();
        
        // Combine both queries
        const allTransactions = [];
        
        sentQuery.forEach(doc => {
            const data = doc.data();
            allTransactions.push({
                ...data,
                id: doc.id,
                direction: 'sent'
            });
        });
        
        receivedQuery.forEach(doc => {
            const data = doc.data();
            // Check if already added (avoid duplicates)
            if (!allTransactions.find(t => t.id === doc.id)) {
                allTransactions.push({
                    ...data,
                    id: doc.id,
                    direction: 'received'
                });
            }
        });
        
        // Sort by timestamp in JavaScript (newest first)
        allTransactions.sort((a, b) => {
            const timeA = a.timestamp?.toMillis ? a.timestamp.toMillis() : new Date(a.timestamp).getTime();
            const timeB = b.timestamp?.toMillis ? b.timestamp.toMillis() : new Date(b.timestamp).getTime();
            return timeB - timeA;
        });
        
        // Merge with local storage (avoid duplicates)
        const existingIds = new Set(transactionHistory.map(t => t.transaction_id || t.id));
        
        allTransactions.forEach(tx => {
            if (!existingIds.has(tx.transaction_id || tx.id)) {
                transactionHistory.push(tx);
            }
        });
        
        // Re-sort after merging
        transactionHistory.sort((a, b) => {
            const timeA = a.timestamp?.toMillis ? a.timestamp.toMillis() : new Date(a.timestamp).getTime();
            const timeB = b.timestamp?.toMillis ? b.timestamp.toMillis() : new Date(b.timestamp).getTime();
            return timeB - timeA;
        });
        
        console.log(`[Firestore] Loaded ${allTransactions.length} transactions (${sentQuery.size} sent, ${receivedQuery.size} received)`);
        
        // Save merged history
        saveTransactionHistory();
        
    } catch (error) {
        console.error('[Firestore] Error loading transactions:', error);
        // Don't show error to user, just use local storage data
    }
}

// Save transaction history for current user
function saveTransactionHistory() {
    const key = getUserHistoryKey();
    localStorage.setItem(key, JSON.stringify(transactionHistory));
}

// Build contacts from transaction history (people the user has paid)
function buildContactsFromHistory() {
    const contacts = new Map();
    
    // Add people user has SENT money to
    transactionHistory.filter(tx => tx.sender_id === currentUser?.upiId).forEach(tx => {
        if (!contacts.has(tx.receiver_id)) {
            const name = tx.receiver_name || tx.receiver_id.split('@')[0] || 'User';
            contacts.set(tx.receiver_id, {
                name: name.charAt(0).toUpperCase() + name.slice(1),
                upi: tx.receiver_id,
                avatar: name.substring(0, 2).toUpperCase(),
                color: generateAvatarColor(tx.receiver_id),
                lastTransaction: tx.timestamp
            });
        }
    });
    
    // Add people user has RECEIVED money from
    transactionHistory.filter(tx => tx.receiver_id === currentUser?.upiId).forEach(tx => {
        if (!contacts.has(tx.sender_id)) {
            const name = tx.sender_name || tx.sender_id.split('@')[0] || 'User';
            contacts.set(tx.sender_id, {
                name: name.charAt(0).toUpperCase() + name.slice(1),
                upi: tx.sender_id,
                avatar: name.substring(0, 2).toUpperCase(),
                color: generateAvatarColor(tx.sender_id),
                lastTransaction: tx.timestamp
            });
        }
    });
    
    // Convert to array and sort by most recent
    userContacts = Array.from(contacts.values()).sort((a, b) => 
        new Date(b.lastTransaction) - new Date(a.lastTransaction)
    );
    
    console.log(`[Contacts] Built ${userContacts.length} contacts from history`);
    return userContacts;
}

// ===== ADVANCED SAFETY FEATURES =====

// 1. DELAY PAYMENT SAFETY FEATURE
function showDelayModal(fraudResult, callback) {
    const modal = document.getElementById('delayModal');
    const countdownEl = document.getElementById('delayCountdown');
    const btnTimerEl = document.getElementById('delayBtnTimer');
    const proceedBtn = document.getElementById('delayProceedBtn');
    const cancelBtn = document.getElementById('delayCancelBtn');
    const reasonsEl = document.getElementById('delayReasons');
    
    if (fraudResult.reasons && fraudResult.reasons.length > 0) {
        reasonsEl.innerHTML = '<ul>' + fraudResult.reasons.map(r => `<li>${r}</li>`).join('') + '</ul>';
    }
    
    modal.style.display = 'flex';
    let seconds = 10;
    
    proceedBtn.disabled = true;
    btnTimerEl.textContent = `(${seconds}s)`;
    countdownEl.textContent = seconds;
    
    const timer = setInterval(() => {
        seconds--;
        countdownEl.textContent = seconds;
        btnTimerEl.textContent = `(${seconds}s)`;
        
        if (seconds <= 0) {
            clearInterval(timer);
            proceedBtn.disabled = false;
            btnTimerEl.textContent = '';
            countdownEl.textContent = '✓';
        }
    }, 1000);
    
    proceedBtn.onclick = () => {
        clearInterval(timer);
        modal.style.display = 'none';
        callback(true);
    };
    
    cancelBtn.onclick = () => {
        clearInterval(timer);
        modal.style.display = 'none';
        callback(false);
    };
}

// 2. TRUSTED CONTACTS SYSTEM
async function loadTrustedContacts() {
    if (!currentUser?.uid) return;
    try {
        const doc = await db.collection('trusted_contacts').doc(currentUser.uid).get();
        if (doc.exists) {
            const data = doc.data();
            trustedContacts = new Set(data.contacts || []);
            updateTrustedContactsCount();
        }
    } catch (error) {
        console.error('[Trusted] Error:', error);
    }
}

async function addToTrustedContacts(upiId) {
    if (!currentUser?.uid || !upiId) return;
    trustedContacts.add(upiId);
    await db.collection('trusted_contacts').doc(currentUser.uid).set({
        contacts: Array.from(trustedContacts),
        updatedAt: firebase.firestore.FieldValue.serverTimestamp()
    });
    updateTrustedContactsUI(upiId, true);
    updateTrustedContactsCount();
}

async function removeFromTrustedContacts(upiId) {
    if (!currentUser?.uid || !upiId) return;
    trustedContacts.delete(upiId);
    await db.collection('trusted_contacts').doc(currentUser.uid).set({
        contacts: Array.from(trustedContacts),
        updatedAt: firebase.firestore.FieldValue.serverTimestamp()
    });
    updateTrustedContactsUI(upiId, false);
    updateTrustedContactsCount();
}

function isTrustedContact(upiId) {
    return trustedContacts.has(upiId);
}

function updateTrustedContactsUI(upiId, isTrusted) {
    const trustStatusText = document.getElementById('trustStatusText');
    const markTrustedBtn = document.getElementById('markTrustedBtn');
    
    if (isTrusted) {
        trustStatusText.textContent = '✓ This contact is trusted';
        markTrustedBtn.innerHTML = '<i class="fas fa-heart-broken"></i> Remove Trusted';
        markTrustedBtn.classList.add('trusted');
        markTrustedBtn.onclick = () => removeFromTrustedContacts(upiId);
    } else {
        trustStatusText.textContent = 'Not in trusted list';
        markTrustedBtn.innerHTML = '<i class="fas fa-heart"></i> Mark Trusted';
        markTrustedBtn.classList.remove('trusted');
        markTrustedBtn.onclick = () => addToTrustedContacts(upiId);
    }
}

function updateTrustedContactsCount() {
    const countEl = document.getElementById('trustedContactsCount');
    if (countEl) countEl.textContent = trustedContacts.size;
}

function checkAndShowTrustSection(receiverUpi) {
    const trustSection = document.getElementById('trustSection');
    const reasonSection = document.querySelector('.reason-section');
    
    if (!trustSection) return;
    
    if (receiverUpi && receiverUpi !== currentUser?.upiId) {
        trustSection.style.display = 'block';
        const isTrusted = isTrustedContact(receiverUpi);
        updateTrustedContactsUI(receiverUpi, isTrusted);
        
        // If trusted, hide reason section (trusted contacts skip reasons)
        if (reasonSection) {
            if (isTrusted) {
                reasonSection.style.display = 'none';
                // Auto-select 'friend' for trusted contacts
                document.getElementById('selectedReason').value = 'friend';
            } else {
                reasonSection.style.display = 'block';
            }
        }
    } else {
        trustSection.style.display = 'none';
        // Show reason section for non-validated receivers
        if (reasonSection) reasonSection.style.display = 'block';
    }
}

// 3. SCREEN SHARING DETECTION
function initializeScreenShareDetection() {
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) {
            screenShareIndicators.visibilityChanges++;
            screenShareIndicators.focusLossCount++;
            checkScreenShareRisk();
        }
    });
    
    window.addEventListener('blur', () => {
        screenShareIndicators.focusLossCount++;
        checkScreenShareRisk();
    });
    
    window.addEventListener('focus', () => {
        const timeAway = Date.now() - screenShareIndicators.lastFocusTime;
        if (timeAway > 500) screenShareIndicators.tabSwitches++;
    });
}

function checkScreenShareRisk() {
    const total = screenShareIndicators.visibilityChanges + 
                  screenShareIndicators.focusLossCount + 
                  screenShareIndicators.tabSwitches;
    if (total >= 3 && !isPaymentInProgress()) {
        showScreenShareWarning();
    }
}

function isPaymentInProgress() {
    return pendingTransaction !== null;
}

function showScreenShareWarning() {
    const modal = document.getElementById('screenShareModal');
    const indicatorsEl = document.getElementById('screenShareIndicators');
    
    let indicators = [];
    if (screenShareIndicators.visibilityChanges > 0) {
        indicators.push(`Tab switched ${screenShareIndicators.visibilityChanges} times`);
    }
    if (screenShareIndicators.focusLossCount > 0) {
        indicators.push(`Window focus lost ${screenShareIndicators.focusLossCount} times`);
    }
    
    indicatorsEl.innerHTML = indicators.map(i => `<li>${i}</li>`).join('');
    modal.style.display = 'flex';
    
    document.getElementById('screenShareCancelBtn').onclick = () => {
        modal.style.display = 'none';
        showView('homeView');
    };
    
    document.getElementById('screenShareProceedBtn').onclick = () => {
        modal.style.display = 'none';
    };
}

// 4. TRANSACTION REASON INPUT
function initializeTransactionReason() {
    const reasonBtns = document.querySelectorAll('.reason-btn');
    const selectedReasonInput = document.getElementById('selectedReason');
    
    reasonBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            reasonBtns.forEach(b => b.classList.remove('selected'));
            btn.classList.add('selected');
            selectedReasonInput.value = btn.dataset.reason;
        });
    });
}

function getSelectedTransactionReason() {
    return document.getElementById('selectedReason')?.value || 'unknown';
}

function calculateReasonRisk(reason) {
    switch(reason) {
        case 'friend': return 0.0;
        case 'business': return 0.05;
        case 'delivery': return 0.1;
        case 'unknown': return 0.2;
        default: return 0.15;
    }
}

function resetTransactionReason() {
    document.querySelectorAll('.reason-btn').forEach(btn => btn.classList.remove('selected'));
    const input = document.getElementById('selectedReason');
    if (input) input.value = '';
}

// 5. EMERGENCY CANCEL PAYMENT
function showEmergencyCancelModal(paymentData, seconds, callback) {
    const modal = document.getElementById('emergencyCancelModal');
    const countdownEl = document.getElementById('emergencyCountdown');
    const progressEl = document.getElementById('emergencyProgress');
    const cancelBtn = document.getElementById('emergencyCancelPaymentBtn');
    const confirmBtn = document.getElementById('emergencyConfirmBtn');
    const doneBtn = document.getElementById('emergencyDoneBtn');
    const detailsEl = document.getElementById('emergencyTransactionDetails');
    const statusText = document.getElementById('emergencyStatusText');
    const processingSpinner = document.getElementById('emergencyProcessingSpinner');
    
    // Reset button visibility - IMPORTANT!
    cancelBtn.style.display = 'flex';
    if (confirmBtn) confirmBtn.style.display = 'flex';
    doneBtn.style.display = 'none';
    
    // Show processing status
    if (statusText) statusText.textContent = 'Payment processing... Cancel within';
    if (processingSpinner) processingSpinner.style.display = 'block';
    
    detailsEl.innerHTML = `
        <p><strong>Amount:</strong> $${paymentData.amount}</p>
        <p><strong>To:</strong> ${paymentData.receiver}</p>
        <p><strong>Status:</strong> <span style="color: #f59e0b; font-weight: 600;">⏳ Processing</span></p>
    `;
    
    modal.style.display = 'flex';
    
    let remaining = seconds;
    const total = seconds;
    
    const updateProgress = () => {
        const pct = (remaining / total) * 100;
        progressEl.style.width = `${pct}%`;
        countdownEl.textContent = `${remaining} seconds`;
    };
    
    updateProgress();
    
    const timer = setInterval(() => {
        remaining--;
        updateProgress();
        
        if (remaining <= 0) {
            clearInterval(timer);
            cancelBtn.style.display = 'none';
            if (confirmBtn) confirmBtn.style.display = 'none';
            doneBtn.style.display = 'block';
            countdownEl.textContent = 'Payment completed';
            if (statusText) statusText.textContent = 'Payment successfully sent!';
            if (processingSpinner) processingSpinner.style.display = 'none';
            callback(false);
        }
    }, 1000);
    
    // Cancel button - abort payment
    cancelBtn.onclick = () => {
        clearInterval(timer);
        modal.style.display = 'none';
        callback(true); // true = cancelled
    };
    
    // Confirm button - skip timer and proceed immediately
    if (confirmBtn) {
        confirmBtn.onclick = () => {
            clearInterval(timer);
            cancelBtn.style.display = 'none';
            confirmBtn.style.display = 'none';
            doneBtn.style.display = 'block';
            countdownEl.textContent = 'Payment completed';
            if (statusText) statusText.textContent = 'Payment confirmed by user!';
            if (processingSpinner) processingSpinner.style.display = 'none';
            callback(false); // false = not cancelled (proceed)
        };
    }
    
    doneBtn.onclick = () => {
        modal.style.display = 'none';
    };
}

// 6. DIGITAL IDENTITY SCORE
async function calculateTrustScore() {
    if (!currentUser?.upiId) return 50;
    
    let score = 50;
    
    // Transaction history (+5 per 10 txns, max 20)
    score += Math.min(20, Math.floor(transactionHistory.length / 10) * 5);
    
    // Account age bonus (simulated)
    score += 10;
    
    score = Math.max(0, Math.min(100, score));
    currentTrustScore = score;
    return score;
}

async function updateTrustScoreDisplay() {
    const score = await calculateTrustScore();
    
    const valueEl = document.getElementById('trustScoreValue');
    const barEl = document.getElementById('trustScoreBar');
    const labelEl = document.getElementById('trustScoreLabel');
    
    if (valueEl) valueEl.textContent = score;
    if (barEl) barEl.style.width = `${score}%`;
    
    if (labelEl) {
        if (score >= 80) {
            labelEl.textContent = 'Excellent - Highly Trusted';
        } else if (score >= 60) {
            labelEl.textContent = 'Good - Trusted User';
        } else if (score >= 40) {
            labelEl.textContent = 'Fair - Caution Needed';
        } else {
            labelEl.textContent = 'Low - Extra Verification';
        }
    }
}

// 7. RISK HISTORY TIMELINE
async function loadRiskTimeline() {
    const container = document.getElementById('riskTimelineContainer');
    if (!container) return;
    
    let safe = 0, medium = 0, blocked = 0;
    container.innerHTML = '';
    
    const allTx = [...transactionHistory].reverse();
    
    for (const tx of allTx) {
        const risk = tx.risk_level || 'LOW';
        const score = tx.fraud_probability || 0;
        const status = tx.status || 'completed';
        
        if (status === 'blocked') blocked++;
        else if (risk === 'HIGH' || score > 0.5) medium++;
        else safe++;
        
        const item = document.createElement('div');
        item.className = `timeline-item ${status === 'blocked' ? 'danger' : (score > 0.5 ? 'warning' : 'safe')}`;
        
        const date = tx.timestamp ? new Date(tx.timestamp.toMillis ? tx.timestamp.toMillis() : tx.timestamp) : new Date();
        
        item.innerHTML = `
            <div class="timeline-icon"><i class="fas ${status === 'blocked' ? 'fa-ban' : (score > 0.5 ? 'fa-exclamation' : 'fa-check')}"></i></div>
            <div class="timeline-content">
                <div class="timeline-title">$${tx.amount} ${tx.sender_id === currentUser?.upiId ? 'Sent' : 'Received'}</div>
                <div class="timeline-meta">${date.toLocaleDateString()}</div>
                <span class="timeline-risk ${score > 0.5 ? 'warning' : 'safe'}">${status === 'blocked' ? 'BLOCKED' : (score > 0.5 ? 'HIGH RISK' : 'SAFE')}</span>
            </div>
        `;
        container.appendChild(item);
    }
    
    document.getElementById('safeTxCount').textContent = safe;
    document.getElementById('mediumTxCount').textContent = medium;
    document.getElementById('blockedTxCount').textContent = blocked;
}

function initializeAdvancedFeatures() {
    initializeScreenShareDetection();
    initializeTransactionReason();
    loadTrustedContacts();
    initializeMoneySavedCounter();
    initializePressureDetection();
    console.log('✅ Advanced features initialized');
}

// ===== 8. MONEY SAVED COUNTER (IMPACT FEATURE) =====
let userProtectionStats = {
    totalSaved: 0,
    blockedCount: 0
};

async function initializeMoneySavedCounter() {
    if (!currentUser?.uid) return;
    
    try {
        // Load stats from Firebase
        const statsDoc = await db.collection('user_stats').doc(currentUser.uid).get();
        if (statsDoc.exists) {
            userProtectionStats = statsDoc.data();
        }
        
        // Animate counters on load
        animateCounter('moneySavedCounter', userProtectionStats.totalSaved || 0, '₹');
        animateCounter('fraudBlockedCounter', userProtectionStats.blockedCount || 0, '');
        
        console.log('[Money Saved] Loaded stats:', userProtectionStats);
    } catch (error) {
        console.error('[Money Saved] Error loading stats:', error);
    }
}

async function updateMoneySavedCounter(blockedAmount) {
    if (!currentUser?.uid) return;
    
    userProtectionStats.totalSaved += blockedAmount;
    userProtectionStats.blockedCount += 1;
    
    // Update Firebase
    try {
        await db.collection('user_stats').doc(currentUser.uid).set({
            totalSaved: userProtectionStats.totalSaved,
            blockedCount: userProtectionStats.blockedCount,
            lastUpdated: firebase.firestore.FieldValue.serverTimestamp()
        });
        
        // Animate the update
        animateCounter('moneySavedCounter', userProtectionStats.totalSaved, '₹');
        animateCounter('fraudBlockedCounter', userProtectionStats.blockedCount, '');
        
        // Trigger shine animation
        const animation = document.getElementById('savedAnimation');
        if (animation) {
            animation.style.animation = 'none';
            setTimeout(() => animation.style.animation = 'shine 3s infinite', 10);
        }
        
        console.log('[Money Saved] Updated:', userProtectionStats);
    } catch (error) {
        console.error('[Money Saved] Error saving stats:', error);
    }
}

function animateCounter(elementId, targetValue, prefix = '') {
    const element = document.getElementById(elementId);
    if (!element) return;
    
    const startValue = parseInt(element.textContent.replace(/[^0-9]/g, '')) || 0;
    const duration = 1000;
    const startTime = performance.now();
    
    function updateCounter(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        
        // Easing function
        const easeOutQuart = 1 - Math.pow(1 - progress, 4);
        const currentValue = Math.floor(startValue + (targetValue - startValue) * easeOutQuart);
        
        element.textContent = prefix + currentValue.toLocaleString();
        
        if (progress < 1) {
            requestAnimationFrame(updateCounter);
        }
    }
    
    requestAnimationFrame(updateCounter);
}

// ===== 9. SMART SUGGESTIONS ENGINE =====
function generateSmartSuggestions(fraudResult, receiverUpi, amount) {
    const suggestions = [];
    
    // 1. New receiver check
    const isNewReceiver = !userContacts.find(c => c.upi === receiverUpi);
    if (isNewReceiver) {
        suggestions.push({
            icon: 'fa-user-plus',
            type: 'info',
            message: 'You have not transacted with this user before'
        });
    }
    
    // 2. Unusual amount check
    const avgAmount = calculateAverageTransactionAmount();
    if (amount > avgAmount * 2) {
        suggestions.push({
            icon: 'fa-chart-line',
            type: 'warning',
            message: `This amount is ${Math.round(amount / avgAmount)}x higher than your usual payments`
        });
    }
    
    // 3. Fraud-based suggestions
    if (fraudResult.fraud_probability > 0.5) {
        suggestions.push({
            icon: 'fa-exclamation-triangle',
            type: 'danger',
            message: 'This looks risky. Try verifying receiver first.'
        });
    } else if (fraudResult.fraud_probability > 0.3) {
        suggestions.push({
            icon: 'fa-info-circle',
            type: 'warning',
            message: 'Consider double-checking receiver details'
        });
    }
    
    // 4. Time-based suggestion (late night)
    const hour = new Date().getHours();
    if (hour < 6 || hour > 23) {
        suggestions.push({
            icon: 'fa-moon',
            type: 'info',
            message: 'Late night transaction. Verify before proceeding.'
        });
    }
    
    return suggestions;
}

function calculateAverageTransactionAmount() {
    const sentTransactions = transactionHistory.filter(tx => 
        tx.sender_id === currentUser?.upiId && tx.status === 'completed'
    );
    
    if (sentTransactions.length === 0) return 1000; // Default
    
    const total = sentTransactions.reduce((sum, tx) => sum + (tx.amount || 0), 0);
    return total / sentTransactions.length;
}

function showSmartSuggestions(suggestions) {
    if (!suggestions || suggestions.length === 0) return;
    
    // Create suggestions HTML
    const suggestionsHtml = suggestions.map(s => `
        <div class="suggestion-item ${s.type}">
            <i class="fas ${s.icon}"></i>
            <span>${s.message}</span>
        </div>
    `).join('');
    
    // Show in fraud modal (or create a dedicated suggestions area)
    const delayReasons = document.getElementById('delayReasons');
    if (delayReasons) {
        delayReasons.innerHTML = `
            <div class="smart-suggestions">
                <h4>🧠 Smart Suggestions</h4>
                ${suggestionsHtml}
            </div>
        `;
    }
}

// ===== 10. SCAM PRESSURE DETECTION =====
let pressureIndicators = {
    payButtonClickTime: null,
    amountInputTime: null,
    receiverInputTime: null,
    typingSpeed: [],
    rapidClicks: 0,
    lastClickTime: null
};

function initializePressureDetection() {
    // Track typing speed in amount input
    const amountInput = document.getElementById('paymentAmount');
    if (amountInput) {
        let lastKeystroke = Date.now();
        amountInput.addEventListener('keydown', () => {
            const now = Date.now();
            const speed = now - lastKeystroke;
            pressureIndicators.typingSpeed.push(speed);
            if (pressureIndicators.typingSpeed.length > 10) {
                pressureIndicators.typingSpeed.shift();
            }
            lastKeystroke = now;
            pressureIndicators.amountInputTime = now;
        });
    }
    
    // Track receiver input time
    const receiverInput = document.getElementById('receiverUpi');
    if (receiverInput) {
        receiverInput.addEventListener('input', () => {
            if (!pressureIndicators.receiverInputTime) {
                pressureIndicators.receiverInputTime = Date.now();
            }
        });
    }
    
    // Track rapid clicks on Pay button
    const payBtn = document.getElementById('payBtn');
    if (payBtn) {
        payBtn.addEventListener('click', () => {
            const now = Date.now();
            if (pressureIndicators.lastClickTime && 
                (now - pressureIndicators.lastClickTime) < 500) {
                pressureIndicators.rapidClicks++;
            }
            pressureIndicators.lastClickTime = now;
        });
    }
    
    console.log('[Pressure Detection] Initialized');
}

function calculatePressureScore() {
    let score = 0;
    
    // 1. Time from opening payment to clicking pay (if < 3 seconds, high pressure)
    if (pressureIndicators.receiverInputTime && pressureIndicators.amountInputTime) {
        const timeToFill = pressureIndicators.amountInputTime - pressureIndicators.receiverInputTime;
        if (timeToFill < 3000) score += 30;
        else if (timeToFill < 5000) score += 15;
    }
    
    // 2. Typing speed (very fast = pressure)
    if (pressureIndicators.typingSpeed.length > 0) {
        const avgSpeed = pressureIndicators.typingSpeed.reduce((a, b) => a + b, 0) / 
                         pressureIndicators.typingSpeed.length;
        if (avgSpeed < 100) score += 25; // Very fast typing
        else if (avgSpeed < 200) score += 10;
    }
    
    // 3. Rapid clicks
    if (pressureIndicators.rapidClicks >= 3) score += 25;
    else if (pressureIndicators.rapidClicks >= 1) score += 10;
    
    return Math.min(100, score);
}

function resetPressureIndicators() {
    pressureIndicators = {
        payButtonClickTime: null,
        amountInputTime: null,
        receiverInputTime: null,
        typingSpeed: [],
        rapidClicks: 0,
        lastClickTime: null
    };
}

// ===== 11. PRESSURE WARNING SYSTEM =====
function showPressureWarning(callback) {
    const modal = document.getElementById('delayModal');
    const title = modal.querySelector('h2');
    const message = modal.querySelector('.delay-message');
    const countdownEl = document.getElementById('delayCountdown');
    const btnTimerEl = document.getElementById('delayBtnTimer');
    const proceedBtn = document.getElementById('delayProceedBtn');
    const cancelBtn = document.getElementById('delayCancelBtn');
    
    // Change modal content for pressure warning
    title.textContent = '⚠️ Take a Moment';
    message.innerHTML = 'You seem to be in a hurry. Many scams involve urgency. Please verify before proceeding.';
    
    modal.style.display = 'flex';
    
    let seconds = 5; // Forced 5-second delay
    proceedBtn.disabled = true;
    btnTimerEl.textContent = `(${seconds}s)`;
    countdownEl.textContent = seconds;
    
    const timer = setInterval(() => {
        seconds--;
        countdownEl.textContent = seconds;
        btnTimerEl.textContent = `(${seconds}s)`;
        
        if (seconds <= 0) {
            clearInterval(timer);
            proceedBtn.disabled = false;
            btnTimerEl.textContent = '';
            countdownEl.textContent = '✓';
        }
    }, 1000);
    
    // Restore original content after modal closes
    const originalTitle = title.textContent;
    const originalMessage = message.innerHTML;
    
    proceedBtn.onclick = () => {
        clearInterval(timer);
        modal.style.display = 'none';
        // Restore original content
        title.textContent = originalTitle;
        message.innerHTML = originalMessage;
        callback(true);
    };
    
    cancelBtn.onclick = () => {
        clearInterval(timer);
        modal.style.display = 'none';
        // Restore original content
        title.textContent = originalTitle;
        message.innerHTML = originalMessage;
        callback(false);
    };
}

// ===== 12. COMBINED FRAUD DECISION ENGINE =====
async function evaluateTransactionRisk(transactionData, fraudResult) {
    const signals = {
        mlFraudProbability: fraudResult.fraud_probability || 0,
        riskLevel: fraudResult.risk_level || 'LOW',
        receiverRisk: await getReceiverRiskScore(transactionData.receiver_id),
        pressureScore: calculatePressureScore(),
        isTrustedContact: isTrustedContact(transactionData.receiver_id),
        transactionReason: transactionData.reason || 'unknown'
    };
    
    console.log('[Risk Engine] Signals:', signals);
    
    // Combined scoring
    let combinedRisk = signals.mlFraudProbability;
    
    // Adjust based on other signals
    if (signals.isTrustedContact) {
        combinedRisk *= 0.5; // Reduce risk for trusted contacts
    }
    
    if (signals.pressureScore > 50) {
        combinedRisk += 0.2; // Increase risk if user is under pressure
    }
    
    if (signals.receiverRisk > 0.5) {
        combinedRisk += 0.15; // Increase risk for high-risk receivers
    }
    
    if (signals.transactionReason === 'unknown') {
        combinedRisk += 0.1; // Increase risk for unknown reasons
    }
    
    // Cap at 1.0
    combinedRisk = Math.min(1.0, combinedRisk);
    
    // Generate recommendations
    const recommendations = [];
    if (signals.pressureScore > 50) {
        recommendations.push('pressure_warning');
    }
    if (combinedRisk > 0.5) {
        recommendations.push('delay_payment');
    }
    if (combinedRisk > 0.7) {
        recommendations.push('block');
    }
    
    return {
        combinedRisk,
        signals,
        recommendations,
        decision: combinedRisk > 0.7 ? 'block' : (combinedRisk > 0.5 ? 'delay' : 'allow')
    };
}

async function getReceiverRiskScore(upiId) {
    // Get receiver's trust score and feedback
    try {
        const usersSnapshot = await db.collection('users')
            .where('upiId', '==', upiId.toLowerCase())
            .limit(1)
            .get();
        
        if (!usersSnapshot.empty) {
            const userData = usersSnapshot.docs[0].data();
            const feedbackQuery = await db.collection('feedback')
                .where('receiver_id', '==', upiId)
                .where('is_scam', '==', true)
                .get();
            
            const scamReports = feedbackQuery.size;
            return Math.min(1.0, scamReports * 0.2); // 5 reports = max risk
        }
    } catch (error) {
        console.error('[Risk Engine] Error getting receiver risk:', error);
    }
    return 0.3; // Default medium risk for unknown receivers
}

// Generate consistent avatar color based on UPI ID
function generateAvatarColor(upiId) {
    const colors = [
        'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
        'linear-gradient(135deg, #f093fb 0%, #f5576c 100%)',
        'linear-gradient(135deg, #4facfe 0%, #00f2fe 100%)',
        'linear-gradient(135deg, #43e97b 0%, #38f9d7 100%)',
        'linear-gradient(135deg, #fa709a 0%, #fee140 100%)',
        'linear-gradient(135deg, #ff6b6b 0%, #ee5a6f 100%)',
        'linear-gradient(135deg, #4ecdc4 0%, #44a08d 100%)',
        'linear-gradient(135deg, #45b7d1 0%, #96c93d 100%)'
    ];
    let hash = 0;
    for (let i = 0; i < upiId.length; i++) {
        hash = upiId.charCodeAt(i) + ((hash << 5) - hash);
    }
    return colors[Math.abs(hash) % colors.length];
}

// Initialize App
document.addEventListener('DOMContentLoaded', function() {
    initializePayGuard();
});

function initializePayGuard() {
    updateTime();
    setInterval(updateTime, 60000);
    
    renderMiniTransactions();
    updateBalanceDisplay();
    
    // Check Firebase Auth State
    setupAuthStateListener();
    
    // Setup Auth Event Listeners
    setupAuthListeners();
    
    // Navigation
    setupNavigation();
    
    // Home View
    document.getElementById('payBtn').addEventListener('click', () => {
        // Check if account is frozen
        if (!checkAccountStatus()) {
            return;
        }
        // Check if PIN is set before allowing payment
        if (!currentUser.pin) {
            showPinSetupModal();
        } else {
            showView('paymentView');
        }
    });
    document.getElementById('historyBtn').addEventListener('click', () => showView('historyView'));
    document.getElementById('viewAllBtn').addEventListener('click', () => showView('historyView'));
    document.getElementById('toggleBalance').addEventListener('click', toggleBalance);
    
    // Quick contacts
    document.querySelectorAll('.contact-item').forEach(item => {
        item.addEventListener('click', () => {
            // Check if account is frozen
            if (!checkAccountStatus()) {
                return;
            }
            if (!currentUser.pin) {
                showPinSetupModal();
                return;
            }
            const upi = item.dataset.upi;
            selectContact(upi);
        });
    });
    
    // Payment View - Tabs
    document.getElementById('upiTab').addEventListener('click', () => switchPaymentType('upi'));
    document.getElementById('bankTab').addEventListener('click', () => switchPaymentType('bank'));
    
    // Payment View - UPI Section
    document.getElementById('cancelPayBtn').addEventListener('click', () => showView('homeView'));
    document.getElementById('proceedPayBtn').addEventListener('click', initiatePayment);
    document.getElementById('paymentAmount').addEventListener('input', updatePayButton);
    document.getElementById('receiverUpi').addEventListener('input', debounce(validateUpi, 500));
    
    // Bank Transfer Section
    document.getElementById('bankAccountNumber').addEventListener('input', debounce(validateBankDetails, 500));
    document.getElementById('bankIfsc').addEventListener('input', debounce(validateBankDetails, 500));
    document.getElementById('bankName').addEventListener('change', debounce(validateBankDetails, 300));
    
    // Quick amounts
    document.querySelectorAll('.quick-amount').forEach(btn => {
        btn.addEventListener('click', () => {
            document.getElementById('paymentAmount').value = btn.dataset.amount;
            updatePayButton();
        });
    });
    
    // Modals
    document.getElementById('modalCancelBtn').addEventListener('click', closeFraudModal);
    document.getElementById('modalProceedBtn').addEventListener('click', proceedDespiteWarning);
    document.getElementById('blockModalClose').addEventListener('click', closeBlockModal);
    document.getElementById('otpCancelBtn').addEventListener('click', closeOtpModal);
    document.getElementById('otpVerifyBtn').addEventListener('click', verifyOTP);
    
    // PIN Setup Modal
    setupPinKeypad('pinSetupKeypad', 'pinSetupDisplay', handlePinSetup);
    
    // PIN Verify Modal
    document.getElementById('pinVerifyCancelBtn').addEventListener('click', closePinVerifyModal);
    setupPinKeypad('pinVerifyKeypad', 'pinVerifyDisplay', handlePinVerify);
    
    // Resend OTP
    document.getElementById('resendOtp').addEventListener('click', () => {
        generateOTP();
    });
    
    // OTP inputs
    setupOtpInputs();
    
    // Result View
    document.getElementById('doneBtn').addEventListener('click', () => showView('homeView'));
    document.getElementById('markSafeBtn').addEventListener('click', () => submitFeedback('safe'));
    document.getElementById('markScamBtn').addEventListener('click', () => submitFeedback('scam'));
    
    // History filters
    document.querySelectorAll('.filter-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            renderFullHistory(btn.dataset.filter);
        });
    });
    
    console.log('✅ PayGuard Initialized');
}

// ===== PIN SYSTEM =====

let tempPin = '';
let tempVerifyPin = '';

function setupPinKeypad(keypadId, displayId, callback) {
    const keypad = document.getElementById(keypadId);
    if (!keypad) return;
    
    keypad.addEventListener('click', (e) => {
        const key = e.target.closest('.pin-key');
        if (!key) return;
        
        const keyValue = key.dataset.key;
        const action = key.dataset.action;
        
        if (keyValue !== undefined) {
            // Number key pressed
            if (tempPin.length < 4) {
                tempPin += keyValue;
                updatePinDisplay(displayId, tempPin);
                
                if (tempPin.length === 4) {
                    setTimeout(() => callback(tempPin), 200);
                }
            }
        } else if (action === 'clear') {
            tempPin = '';
            updatePinDisplay(displayId, tempPin);
        } else if (action === 'backspace') {
            tempPin = tempPin.slice(0, -1);
            updatePinDisplay(displayId, tempPin);
        }
    });
}

function updatePinDisplay(displayId, pin) {
    const display = document.getElementById(displayId);
    const dots = display.querySelectorAll('.pin-dot');
    dots.forEach((dot, index) => {
        if (index < pin.length) {
            dot.classList.add('filled');
        } else {
            dot.classList.remove('filled');
        }
    });
}

function showPinSetupModal() {
    tempPin = '';
    updatePinDisplay('pinSetupDisplay', '');
    document.getElementById('pinSetupModal').style.display = 'flex';
}

function closePinSetupModal() {
    document.getElementById('pinSetupModal').style.display = 'none';
    tempPin = '';
    tempVerifyPin = '';
}

function handlePinSetup(pin) {
    if (!tempVerifyPin) {
        // First entry - ask to confirm
        tempVerifyPin = pin;
        tempPin = '';
        updatePinDisplay('pinSetupDisplay', '');
        document.querySelector('#pinSetupModal .modal-header h2').textContent = 'Confirm PIN';
        document.querySelector('#pinSetupModal .modal-body > p').textContent = 'Please enter the same PIN again to confirm.';
    } else {
        // Confirmation entry
        if (pin === tempVerifyPin) {
            // PINs match - save
            currentUser.pin = pin;
            localStorage.setItem('payguard_pin', pin);
            closePinSetupModal();
            showToast('Security PIN set successfully!', 'success');
            showView('paymentView');
        } else {
            // PINs don't match
            showToast('PINs do not match. Please try again.', 'error');
            tempVerifyPin = '';
            tempPin = '';
            updatePinDisplay('pinSetupDisplay', '');
            document.querySelector('#pinSetupModal .modal-header h2').textContent = 'Set Up Security PIN';
            document.querySelector('#pinSetupModal .modal-body > p').textContent = 'Create a 4-digit PIN for secure payments.';
        }
    }
}

function showPinVerifyModal(message, callback) {
    tempPin = '';
    tempVerifyPin = '';
    updatePinDisplay('pinVerifyDisplay', '');
    document.getElementById('pinVerifyMessage').textContent = message || 'Please enter your PIN to continue.';
    document.getElementById('pinError').style.display = 'none';
    document.getElementById('pinVerifyModal').style.display = 'flex';
    pinVerificationCallback = callback;
    
    // Update progress to show PIN step active
    document.querySelectorAll('.progress-step[data-step="4"]').forEach(s => s.classList.add('active'));
}

function closePinVerifyModal() {
    document.getElementById('pinVerifyModal').style.display = 'none';
    tempPin = '';
    pinVerificationCallback = null;
}

function handlePinVerify(pin) {
    if (pin === currentUser.pin) {
        // PIN correct - mark as completed
        document.querySelectorAll('.progress-step[data-step="4"]').forEach(s => {
            s.classList.remove('active');
            s.classList.add('completed');
        });
        // Call callback BEFORE closing modal (which nulls the callback)
        if (pinVerificationCallback) {
            const callback = pinVerificationCallback;
            pinVerificationCallback = null; // Clear it before calling to prevent double calls
            callback(true);
        }
        closePinVerifyModal();
    } else {
        // PIN incorrect
        tempPin = '';
        updatePinDisplay('pinVerifyDisplay', '');
        document.getElementById('pinError').style.display = 'block';
        
        // Shake animation
        const display = document.getElementById('pinVerifyDisplay');
        display.style.animation = 'shake 0.5s';
        setTimeout(() => {
            display.style.animation = '';
        }, 500);
    }
}

function requestPinAndOTP(riskLevel, callback) {
    // Step 1: Verify PIN
    let pinMessage = '⚠️ Fraud detected! Additional security required. Enter your PIN.';
    if (riskLevel === 'MEDIUM') {
        pinMessage = 'Additional verification required. Enter your PIN to continue.';
    }
    
    showPinVerifyModal(pinMessage, (pinSuccess) => {
        if (pinSuccess) {
            // Step 2: Generate and show OTP
            generateOTP();
            showOtpModal();
            otpCallback = callback;
        } else {
            callback(false);
        }
    });
}

let otpCallback = null;
let otpAttempts = 0;
const MAX_OTP_ATTEMPTS = 3;
const ACCOUNT_FREEZE_DURATION = 60 * 60 * 1000; // 1 hour in milliseconds

function generateOTP() {
    // Generate random 6-digit OTP
    currentOTP = Math.floor(100000 + Math.random() * 900000).toString();
    console.log('🔐 Generated OTP:', currentOTP); // For demo purposes
    
    // Show OTP prominently on screen (for demo/testing)
    showOTPPopup(currentOTP);
    
    // Start timer
    let seconds = 30;
    const timerEl = document.getElementById('otpTimer');
    const resendBtn = document.getElementById('resendOtp');
    
    resendBtn.disabled = true;
    timerEl.textContent = `Resend available in ${seconds}s`;
    
    if (otpTimerInterval) clearInterval(otpTimerInterval);
    
    otpTimerInterval = setInterval(() => {
        seconds--;
        if (seconds > 0) {
            timerEl.textContent = `Resend available in ${seconds}s`;
        } else {
            clearInterval(otpTimerInterval);
            timerEl.textContent = '';
            resendBtn.disabled = false;
        }
    }, 1000);
}

function showOTPPopup(otp) {
    // Remove any existing OTP popup
    const existingPopup = document.getElementById('otpPopup');
    if (existingPopup) existingPopup.remove();
    
    // Create OTP popup
    const popup = document.createElement('div');
    popup.id = 'otpPopup';
    popup.style.cssText = `
        position: fixed;
        top: 80px;
        left: 50%;
        transform: translateX(-50%);
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        padding: 16px 24px;
        border-radius: 16px;
        box-shadow: 0 8px 32px rgba(102, 126, 234, 0.4);
        z-index: 10000;
        text-align: center;
        min-width: 280px;
        animation: slideDown 0.3s ease;
    `;
    
    popup.innerHTML = `
        <div style="font-size: 12px; opacity: 0.9; margin-bottom: 8px; text-transform: uppercase; letter-spacing: 1px;">
            <i class="fas fa-shield-alt"></i> Security Code
        </div>
        <div style="font-size: 32px; font-weight: 800; letter-spacing: 4px; font-family: monospace;">
            ${otp}
        </div>
        <div style="font-size: 11px; opacity: 0.8; margin-top: 8px;">
            Enter this code to verify payment
        </div>
    `;
    
    document.body.appendChild(popup);
    
    // Auto-remove after 60 seconds
    setTimeout(() => {
        if (popup.parentNode) {
            popup.style.animation = 'slideUp 0.3s ease';
            setTimeout(() => popup.remove(), 300);
        }
    }, 60000);
}

// Update verifyOTP function
function verifyOTP() {
    const inputs = document.querySelectorAll('.otp-digit');
    const enteredOTP = Array.from(inputs).map(i => i.value).join('');
    
    if (enteredOTP.length !== 6) {
        showToast('Please enter complete OTP', 'error');
        return;
    }
    
    // Strict OTP verification - must match generated code exactly
    if (enteredOTP === currentOTP) {
        // Success - reset attempts
        otpAttempts = 0;
        
        closeOtpModal();
        clearInterval(otpTimerInterval);
        
        // Remove OTP popup
        const otpPopup = document.getElementById('otpPopup');
        if (otpPopup) otpPopup.remove();
        
        // Mark OTP step as completed
        document.querySelectorAll('.progress-step[data-step="5"]').forEach(s => {
            s.classList.remove('active');
            s.classList.add('completed');
        });
        
        // Clear inputs
        inputs.forEach(input => input.value = '');
        
        if (otpCallback) {
            otpCallback(true);
            otpCallback = null;
        }
    } else {
        // Wrong OTP - increment attempts
        otpAttempts++;
        const remaining = MAX_OTP_ATTEMPTS - otpAttempts;
        
        if (otpAttempts >= MAX_OTP_ATTEMPTS) {
            // Too many failed attempts - freeze account
            closeOtpModal();
            freezeAccount();
            
            // Show account frozen modal
            showAccountFrozenModal();
            return;
        }
        
        // Show warning with remaining attempts
        showToast(`❌ Invalid OTP! ${remaining} attempt${remaining === 1 ? '' : 's'} remaining.`, 'error');
        
        // Clear inputs with red border
        inputs.forEach(input => {
            input.value = '';
            input.style.borderColor = 'var(--danger)';
        });
        
        // Shake the OTP inputs container
        const otpContainer = document.querySelector('.otp-inputs');
        otpContainer.style.animation = 'shake 0.5s';
        setTimeout(() => {
            otpContainer.style.animation = '';
            inputs.forEach(input => input.style.borderColor = '');
        }, 500);
        
        // Focus first input
        inputs[0].focus();
    }
}

function showAccountFrozenModal() {
    // Create frozen account modal
    const modal = document.createElement('div');
    modal.id = 'frozenModal';
    modal.className = 'modal-overlay';
    modal.style.display = 'flex';
    modal.innerHTML = `
        <div class="modal-content" style="text-align: center; max-width: 320px;">
            <div class="modal-header">
                <div class="block-icon" style="background: var(--danger); margin: 0 auto 16px;">
                    <i class="fas fa-lock"></i>
                </div>
                <h2 style="color: var(--danger);">Account Frozen</h2>
            </div>
            <div class="modal-body">
                <p style="font-size: 15px; color: var(--text-secondary); margin-bottom: 16px;">
                    Your account has been temporarily frozen due to multiple failed OTP attempts.
                </p>
                <div style="background: var(--bg); padding: 16px; border-radius: 12px; margin-bottom: 16px;">
                    <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 8px;">FROZEN UNTIL</p>
                    <p style="font-size: 18px; font-weight: 700; color: var(--danger);" id="frozenUntilTime">--</p>
                </div>
                <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 16px;">
                    Or verify your identity to unfreeze immediately.
                </p>
            </div>
            <div class="modal-footer" style="flex-direction: column; gap: 10px;">
                <button class="btn-primary" onclick="showUnfreezeVerificationModal()" style="background: var(--primary); width: 100%;">
                    <i class="fas fa-shield-alt"></i> Verify Identity to Unfreeze
                </button>
                <button class="btn-secondary" onclick="closeFrozenModal()" style="width: 100%;">
                    Wait for Auto-Unfreeze
                </button>
            </div>
        </div>
    `;

    document.body.appendChild(modal);

    // Show freeze time
    const freezeEnd = localStorage.getItem('payguard_freeze_until');
    if (freezeEnd) {
        const endTime = new Date(parseInt(freezeEnd));
        document.getElementById('frozenUntilTime').textContent = endTime.toLocaleString();
    }
}

function closeFrozenModal() {
    const modal = document.getElementById('frozenModal');
    if (modal) modal.remove();
    showView('homeView');
}

// ===== UNFREEZE ACCOUNT =====
function showUnfreezeVerificationModal() {
    // Close the frozen modal first
    closeFrozenModal();

    // Create verification modal
    const modal = document.createElement('div');
    modal.id = 'unfreezeVerifyModal';
    modal.className = 'modal-overlay';
    modal.style.display = 'flex';
    modal.innerHTML = `
        <div class="modal-content" style="max-width: 360px;">
            <div class="modal-header">
                <div class="block-icon" style="background: var(--primary); margin: 0 auto 16px;">
                    <i class="fas fa-shield-alt"></i>
                </div>
                <h2>Identity Verification</h2>
                <p style="font-size: 14px; color: var(--text-muted); margin-top: 8px;">
                    Verify your identity to unfreeze your account
                </p>
            </div>
            <div class="modal-body">
                <div class="form-group" style="margin-bottom: 16px;">
                    <label style="display: block; font-size: 13px; color: var(--text-muted); margin-bottom: 6px;">
                        Email Address
                    </label>
                    <input type="email" id="unfreezeEmail" class="form-input" placeholder="Enter your email"
                        style="width: 100%; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 15px;">
                </div>
                <div class="form-group" style="margin-bottom: 16px;">
                    <label style="display: block; font-size: 13px; color: var(--text-muted); margin-bottom: 6px;">
                        Password
                    </label>
                    <input type="password" id="unfreezePassword" class="form-input" placeholder="Enter your password"
                        style="width: 100%; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 15px;">
                </div>
                <div class="form-group" style="margin-bottom: 16px;">
                    <label style="display: block; font-size: 13px; color: var(--text-muted); margin-bottom: 6px;">
                        Security Code (Sent to your registered device)
                    </label>
                    <input type="text" id="unfreezeSecurityCode" class="form-input" placeholder="Enter security code"
                        maxlength="6"
                        style="width: 100%; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 15px; letter-spacing: 4px; text-align: center;">
                    <p style="font-size: 12px; color: var(--text-muted); margin-top: 6px;">
                        <i class="fas fa-info-circle"></i> For demo, use code: <strong>123456</strong>
                    </p>
                </div>
                <div id="unfreezeError" style="color: var(--danger); font-size: 13px; text-align: center; display: none; margin-bottom: 12px;">
                    <i class="fas fa-exclamation-circle"></i> <span id="unfreezeErrorText"></span>
                </div>
            </div>
            <div class="modal-footer" style="flex-direction: column; gap: 10px;">
                <button class="btn-primary" onclick="verifyAndUnfreeze()" style="width: 100%;">
                    <i class="fas fa-unlock"></i> Verify & Unfreeze Account
                </button>
                <button class="btn-secondary" onclick="closeUnfreezeModal()" style="width: 100%;">
                    Cancel
                </button>
            </div>
        </div>
    `;

    document.body.appendChild(modal);

    // Focus on first input
    setTimeout(() => document.getElementById('unfreezeEmail').focus(), 100);
}

function closeUnfreezeModal() {
    const modal = document.getElementById('unfreezeVerifyModal');
    if (modal) modal.remove();
    // Re-show frozen modal
    showAccountFrozenModal();
}

async function verifyAndUnfreeze() {
    const email = document.getElementById('unfreezeEmail').value.trim();
    const password = document.getElementById('unfreezePassword').value;
    const securityCode = document.getElementById('unfreezeSecurityCode').value.trim();
    const errorDiv = document.getElementById('unfreezeError');
    const errorText = document.getElementById('unfreezeErrorText');

    // Validate inputs
    if (!email || !password || !securityCode) {
        errorText.textContent = 'Please fill in all fields';
        errorDiv.style.display = 'block';
        return;
    }

    // Verify security code (demo code: 123456)
    if (securityCode !== '123456') {
        errorText.textContent = 'Invalid security code. Use 123456 for demo.';
        errorDiv.style.display = 'block';
        return;
    }

    // Verify email matches current user
    if (email !== currentUser.email) {
        errorText.textContent = 'Email does not match your account';
        errorDiv.style.display = 'block';
        return;
    }

    try {
        // Re-authenticate with Firebase
        const userCredential = await auth.signInWithEmailAndPassword(email, password);

        if (userCredential.user) {
            // Success - unfreeze account
            unfreezeAccount();

            // Close modal
            const modal = document.getElementById('unfreezeVerifyModal');
            if (modal) modal.remove();

            showToast('✅ Account unfrozen successfully!', 'success');
            showView('homeView');
        }
    } catch (error) {
        console.error('Unfreeze verification error:', error);
        errorText.textContent = 'Authentication failed: ' + error.message;
        errorDiv.style.display = 'block';
    }
}

function unfreezeAccount() {
    // Remove freeze from localStorage
    localStorage.removeItem('payguard_freeze_until');
    // Reset OTP attempts
    otpAttempts = 0;
    console.log('🔓 Account unfrozen via identity verification');
}

// ===== NAVIGATION =====
function setupNavigation() {
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', () => {
            const view = item.dataset.view;
            if (view) {
                showView(view);
                document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
                item.classList.add('active');
            }
        });
    });
}

function showView(viewId) {
    console.log('📱 Switching to view:', viewId);
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.getElementById(viewId).classList.add('active');
    
    // Hide/show bottom nav based on view
    const bottomNav = document.getElementById('bottomNav');
    const authViews = ['loginView', 'registerView', 'suspendedView'];
    
    const userInfoDisplay = document.getElementById('userInfoDisplay');
    const logoutBtn = document.getElementById('logoutBtn');
    
    if (authViews.includes(viewId)) {
        // Hide bottom nav on auth pages
        if (bottomNav) bottomNav.style.display = 'none';
        // Also hide header elements
        if (userInfoDisplay) userInfoDisplay.style.display = 'none';
        if (logoutBtn) logoutBtn.style.display = 'none';
    } else {
        // Show bottom nav on main app pages
        if (bottomNav) bottomNav.style.display = 'flex';
        // Show header elements if user is logged in
        if (currentUser.uid) {
            if (userInfoDisplay) userInfoDisplay.style.display = 'flex';
            if (logoutBtn) logoutBtn.style.display = 'block';
        }
    }
    
    if (viewId === 'historyView') {
        renderFullHistory('all');
        updateHistoryStats();
    }
    
    if (viewId === 'homeView') {
        renderMiniTransactions();
        // Refresh contacts when returning to home
        buildContactsFromHistory();
        renderRecentContacts();
    }
    
    if (viewId === 'profileView') {
        updateProfileDisplay();
    }
}

function updateTime() {
    const now = new Date();
    document.getElementById('currentTime').textContent = 
        now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

// ===== BALANCE & WALLET =====
function updateBalanceDisplay() {
    const balanceEl = document.getElementById('userBalance');
    balanceEl.textContent = currentUser.balance.toLocaleString('en-IN', {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2
    });
}

function toggleBalance() {
    const balanceEl = document.getElementById('userBalance');
    const icon = document.getElementById('toggleBalance');
    
    if (balanceEl.dataset.hidden === 'true') {
        updateBalanceDisplay();
        balanceEl.dataset.hidden = 'false';
        icon.className = 'fas fa-eye';
    } else {
        balanceEl.textContent = '••••••';
        balanceEl.dataset.hidden = 'true';
        icon.className = 'fas fa-eye-slash';
    }
}

// ===== PAYMENT FLOW =====
function selectContact(upi) {
    document.getElementById('receiverUpi').value = upi;
    showView('paymentView');
    validateUpi(); // Auto-validate when contact selected
    updatePayButton();
}

let currentPaymentType = 'upi';
let validatedReceiver = null;
let validatedBankReceiver = null;

// Utility: Debounce function
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

// Switch between UPI and Bank transfer
function switchPaymentType(type) {
    currentPaymentType = type;
    
    // Update tabs
    document.getElementById('upiTab').classList.toggle('active', type === 'upi');
    document.getElementById('bankTab').classList.toggle('active', type === 'bank');
    
    // Show/hide sections
    document.getElementById('upiSection').style.display = type === 'upi' ? 'block' : 'none';
    document.getElementById('bankSection').style.display = type === 'bank' ? 'block' : 'none';
    
    // Clear validation
    validatedReceiver = null;
    validatedBankReceiver = null;
    updatePayButton();
}

// Validate UPI ID with visual feedback
async function validateUpi() {
    const upiInput = document.getElementById('receiverUpi');
    const upiId = upiInput.value.trim().toLowerCase();
    
    const validIcon = document.getElementById('upiValidationIcon');
    const invalidIcon = document.getElementById('upiInvalidIcon');
    const receiverInfo = document.getElementById('receiverInfo');
    const receiverName = document.getElementById('receiverName');
    const receiverUpiDisplay = document.getElementById('receiverUpiDisplay');
    const receiverAvatar = document.getElementById('receiverAvatar');
    const validationMsg = document.getElementById('upiValidationMsg');
    
    // Reset UI
    validIcon.style.display = 'none';
    invalidIcon.style.display = 'none';
    receiverInfo.style.display = 'none';
    validationMsg.textContent = '';
    validationMsg.className = 'validation-message';
    validatedReceiver = null;
    
    if (!upiId) {
        updatePayButton();
        return;
    }
    
    // Basic UPI format validation
    const upiRegex = /^[a-zA-Z0-9._-]+@[a-zA-Z0-9]+$/;
    if (!upiRegex.test(upiId)) {
        invalidIcon.style.display = 'flex';
        validationMsg.textContent = 'Invalid UPI format (e.g., name@upi)';
        validationMsg.className = 'validation-message error';
        updatePayButton();
        return;
    }
    
    // Check if it's user's own UPI (self-payment check)
    const currentUserUpiIds = currentUser.upiIds || [currentUser.upiId];
    if (currentUserUpiIds.map(u => u.toLowerCase()).includes(upiId)) {
        invalidIcon.style.display = 'flex';
        validationMsg.textContent = '❌ You cannot send money to your own account';
        validationMsg.className = 'validation-message error';
        updatePayButton();
        return;
    }
    
    try {
        // Check against demo contacts first
        const demoContact = userContacts.find(c => c.upi.toLowerCase() === upiId);
        
        if (demoContact) {
            // Found in demo contacts - need to also check if they exist in Firebase
            validIcon.style.display = 'flex';
            receiverInfo.style.display = 'flex';
            receiverName.textContent = demoContact.name;
            receiverUpiDisplay.textContent = upiId;
            receiverAvatar.textContent = demoContact.avatar;
            receiverAvatar.style.background = demoContact.color;
            validationMsg.textContent = '✓ Valid receiver';
            validationMsg.className = 'validation-message success';
            
            // Try to find demo contact in Firebase for their UID (needed for money transfer)
            let demoContactUid = null;
            try {
                const snapshot = await db.collection('users').get();
                snapshot.forEach(doc => {
                    const userData = doc.data();
                    const userUpiIds = userData.upiIds || [userData.upiId];
                    if (userUpiIds.map(u => u.toLowerCase()).includes(upiId)) {
                        demoContactUid = doc.id;
                    }
                });
            } catch (error) {
                console.warn('Could not lookup demo contact UID:', error);
            }
            
            validatedReceiver = {
                upi: upiId,
                name: demoContact.name,
                type: 'demo',
                uid: demoContactUid  // Now includes UID for money transfer!
            };
            
            // Show trust section and check if trusted
            checkAndShowTrustSection(upiId);
        } else {
            // Search across ALL users in Firebase
            const snapshot = await db.collection('users').get();
            
            let foundUser = null;
            let foundUserId = null;
            
            // Check each user's upi_ids array
            snapshot.forEach(doc => {
                const userData = doc.data();
                const userUpiIds = userData.upiIds || [userData.upiId];
                
                if (userUpiIds.map(u => u.toLowerCase()).includes(upiId)) {
                    foundUser = userData;
                    foundUserId = doc.id;
                }
            });
            
            if (foundUser) {
                validIcon.style.display = 'flex';
                receiverInfo.style.display = 'flex';
                receiverName.textContent = foundUser.name;
                receiverUpiDisplay.textContent = upiId;
                receiverAvatar.textContent = foundUser.name.substring(0, 2).toUpperCase();
                receiverAvatar.style.background = 'linear-gradient(135deg, var(--primary) 0%, var(--primary-dark) 100%)';
                validationMsg.textContent = '✓ Registered user found';
                validationMsg.className = 'validation-message success';
                
                validatedReceiver = {
                    upi: upiId,
                    name: foundUser.name,
                    type: 'registered',
                    uid: foundUserId,
                    isSuspended: foundUser.isSuspended || false
                };
                
                // Show trust section and check if trusted
                checkAndShowTrustSection(upiId);
            } else {
                // Not found
                invalidIcon.style.display = 'flex';
                validationMsg.textContent = '✗ User not found';
                validationMsg.className = 'validation-message error';
            }
        }
    } catch (error) {
        console.warn('Firebase lookup failed:', error);
        // Allow demo contacts even if Firebase is down
        invalidIcon.style.display = 'flex';
        validationMsg.textContent = '⚠ Unable to verify (offline mode)';
        validationMsg.className = 'validation-message error';
    }
    
    updatePayButton();
}

// Validate bank transfer details
async function validateBankDetails() {
    const accountNumber = document.getElementById('bankAccountNumber').value.trim();
    const ifsc = document.getElementById('bankIfsc').value.trim().toUpperCase();
    const bankName = document.getElementById('bankName').value;
    
    const receiverInfo = document.getElementById('bankReceiverInfo');
    const receiverName = document.getElementById('bankReceiverName');
    const receiverDetails = document.getElementById('bankReceiverDetails');
    const receiverAvatar = document.getElementById('bankReceiverAvatar');
    const validationMsg = document.getElementById('bankValidationMsg');
    
    // Reset
    receiverInfo.style.display = 'none';
    validationMsg.textContent = '';
    validationMsg.className = 'validation-message';
    validatedBankReceiver = null;
    
    if (!accountNumber || !ifsc || !bankName) {
        updatePayButton();
        return;
    }
    
    // Basic validations
    if (accountNumber.length < 9) {
        validationMsg.textContent = 'Account number too short';
        validationMsg.className = 'validation-message error';
        updatePayButton();
        return;
    }
    
    if (ifsc.length !== 11) {
        validationMsg.textContent = 'IFSC must be 11 characters';
        validationMsg.className = 'validation-message error';
        updatePayButton();
        return;
    }
    
    try {
        // Look up bank account in Firebase
        const snapshot = await db.collection('users')
            .where('bank_account.account_number', '==', accountNumber)
            .where('bank_account.ifsc', '==', ifsc)
            .get();
        
        if (!snapshot.empty) {
            const userData = snapshot.docs[0].data();
            receiverInfo.style.display = 'flex';
            receiverName.textContent = userData.name;
            receiverDetails.textContent = `${bankName} • ${accountNumber.slice(-4).padStart(accountNumber.length, '*')}`;
            receiverAvatar.textContent = userData.name.substring(0, 2).toUpperCase();
            validationMsg.textContent = '✓ Account verified';
            validationMsg.className = 'validation-message success';
            
            validatedBankReceiver = {
                type: 'bank',
                accountNumber: accountNumber,
                ifsc: ifsc,
                bankName: bankName,
                name: userData.name,
                upi: userData.upiId,
                uid: snapshot.docs[0].id
            };
        } else {
            validationMsg.textContent = '⚠ Account not found in system. Payment will be queued.';
            validationMsg.className = 'validation-message error';
            
            validatedBankReceiver = {
                type: 'bank',
                accountNumber: accountNumber,
                ifsc: ifsc,
                bankName: bankName,
                name: 'Unknown',
                verified: false
            };
        }
    } catch (error) {
        console.warn('Bank lookup failed:', error);
        validationMsg.textContent = '⚠ Unable to verify (offline mode)';
        validationMsg.className = 'validation-message error';
    }
    
    updatePayButton();
}

function updatePayButton() {
    const amount = parseFloat(document.getElementById('paymentAmount').value) || 0;
    const btn = document.getElementById('proceedPayBtn');
    const btnAmount = document.getElementById('btnAmount');
    
    let isValid = false;
    
    if (currentPaymentType === 'upi') {
        const receiver = document.getElementById('receiverUpi').value.trim();
        isValid = amount > 0 && receiver && validatedReceiver !== null;
    } else {
        const account = document.getElementById('bankAccountNumber').value.trim();
        const ifsc = document.getElementById('bankIfsc').value.trim();
        const bank = document.getElementById('bankName').value;
        isValid = amount > 0 && account && ifsc && bank && validatedBankReceiver !== null;
    }
    
    if (isValid) {
        btn.disabled = false;
        btnAmount.textContent = `$${amount.toLocaleString()}`;
    } else {
        btn.disabled = true;
        btnAmount.textContent = '';
    }
}

function checkAccountStatus() {
    const freezeEndTime = localStorage.getItem('payguard_freeze_until');
    if (freezeEndTime) {
        const now = Date.now();
        if (now < parseInt(freezeEndTime)) {
            const remaining = Math.ceil((parseInt(freezeEndTime) - now) / 60000); // minutes
            showToast(`🚫 Account frozen! Try again in ${remaining} minutes or verify identity.`, 'error');
            // Show frozen modal with unfreeze option
            showAccountFrozenModal();
            return false;
        } else {
            // Freeze expired, clear it
            localStorage.removeItem('payguard_freeze_until');
            otpAttempts = 0; // Reset attempts
        }
    }
    return true;
}

function freezeAccount() {
    const freezeUntil = Date.now() + ACCOUNT_FREEZE_DURATION;
    localStorage.setItem('payguard_freeze_until', freezeUntil.toString());
    otpAttempts = 0; // Reset for next time
    showToast('🚫 Account frozen for 1 hour due to multiple failed OTP attempts!', 'error');
}

// ===== FIREBASE AUTHENTICATION =====

function setupAuthStateListener() {
    auth.onAuthStateChanged(async (user) => {
        if (user) {
            // User is signed in
            console.log('✅ User signed in:', user.email);
            currentUser.uid = user.uid;
            currentUser.email = user.email;
            
            // Load user data from Firestore
            await loadUserData(user.uid);
        } else {
            // User is signed out - show login
            console.log('🔒 No user signed in');
            showView('loginView');
        }
    });
}

function setupAuthListeners() {
    // Login form
    const loginBtn = document.getElementById('loginBtn');
    if (loginBtn) {
        loginBtn.addEventListener('click', handleLogin);
        console.log('✅ Login button event listener attached');
    } else {
        console.error('❌ Login button not found');
    }
    
    // Enter key support for login
    const loginPassword = document.getElementById('loginPassword');
    if (loginPassword) {
        loginPassword.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') handleLogin();
        });
    }
    
    // Register form
    const registerBtn = document.getElementById('registerBtn');
    if (registerBtn) {
        registerBtn.addEventListener('click', handleRegister);
        console.log('✅ Register button event listener attached');
    } else {
        console.error('❌ Register button not found');
    }
    
    // Enter key support for register
    const registerPassword = document.getElementById('registerPassword');
    if (registerPassword) {
        registerPassword.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') handleRegister();
        });
    }
    
    // Switch between login/register
    const showRegister = document.getElementById('showRegister');
    if (showRegister) {
        showRegister.addEventListener('click', (e) => {
            e.preventDefault();
            showView('registerView');
        });
    }
    
    const showLogin = document.getElementById('showLogin');
    if (showLogin) {
        showLogin.addEventListener('click', (e) => {
            e.preventDefault();
            showView('loginView');
        });
    }
    
    // Logout buttons
    const logoutBtn = document.getElementById('logoutBtn');
    if (logoutBtn) {
        logoutBtn.addEventListener('click', handleLogout);
    }
    
    const logoutSuspendedBtn = document.getElementById('logoutSuspendedBtn');
    if (logoutSuspendedBtn) {
        logoutSuspendedBtn.addEventListener('click', handleLogout);
    }
}

function showFirebaseWarning() {
    const warningEl = document.getElementById('firebaseWarning');
    if (warningEl) {
        warningEl.style.display = 'flex';
    }
}

async function handleLogin() {
    console.log('🔐 Login button clicked');
    
    // Check if Firebase Auth is available
    if (!auth) {
        console.error('❌ Firebase Auth not initialized');
        showToast('Firebase not initialized. Check console.', 'error');
        return;
    }
    
    const emailInput = document.getElementById('loginEmail');
    const passwordInput = document.getElementById('loginPassword');
    
    if (!emailInput || !passwordInput) {
        console.error('❌ Login form inputs not found');
        showToast('Login form error. Please refresh.', 'error');
        return;
    }
    
    const email = emailInput.value.trim();
    const password = passwordInput.value;

    if (!email || !password) {
        showToast('Please enter email and password', 'error');
        return;
    }

    console.log(`🔐 Attempting login for: ${email}`);

    try {
        showToast('Logging in...', 'info');
        const userCredential = await auth.signInWithEmailAndPassword(email, password);
        console.log('✅ Firebase login successful:', userCredential.user.uid);
        const user = userCredential.user;

        // Load user data and check suspension status
        await loadUserData(user.uid);

    } catch (error) {
        console.error('Login error:', error);
        let errorMsg = 'Login failed: ';
        switch (error.code) {
            case 'auth/user-not-found':
                errorMsg += 'No account found with this email';
                break;
            case 'auth/wrong-password':
                errorMsg += 'Incorrect password';
                break;
            case 'auth/invalid-email':
                errorMsg += 'Invalid email address';
                break;
            case 'auth/configuration-not-found':
                errorMsg += 'Firebase Auth not enabled. Please enable Email/Password auth in Firebase Console';
                showFirebaseWarning();
                break;
            case 'auth/network-request-failed':
                errorMsg += 'Network error. Please check your internet connection';
                break;
            default:
                errorMsg += error.message;
        }
        showToast(errorMsg, 'error');
    }
}

async function handleRegister() {
    console.log('📝 Register button clicked');
    
    // Check if Firebase Auth is available
    if (!auth) {
        console.error('❌ Firebase Auth not initialized');
        showToast('Firebase not initialized. Check console.', 'error');
        return;
    }
    
    const nameInput = document.getElementById('registerName');
    const emailInput = document.getElementById('registerEmail');
    const upiInput = document.getElementById('registerUpi');
    const passwordInput = document.getElementById('registerPassword');
    
    if (!nameInput || !emailInput || !upiInput || !passwordInput) {
        console.error('❌ Register form inputs not found');
        showToast('Register form error. Please refresh.', 'error');
        return;
    }
    
    const name = nameInput.value.trim();
    const email = emailInput.value.trim();
    const upi = upiInput.value.trim();
    const password = passwordInput.value;

    if (!name || !email || !upi || !password) {
        showToast('Please fill all fields', 'error');
        return;
    }

    if (password.length < 6) {
        showToast('Password must be at least 6 characters', 'error');
        return;
    }

    console.log(`📝 Attempting registration for: ${email}, UPI: ${upi}`);

    try {
        showToast('Creating account...', 'info');

        // Check if UPI already exists
        const upiExists = await checkUpiExists(upi);
        if (upiExists) {
            showToast('This UPI ID is already taken. Please choose another.', 'error');
            return;
        }

        const userCredential = await auth.createUserWithEmailAndPassword(email, password);
        console.log('✅ Firebase registration successful:', userCredential.user.uid);
        const user = userCredential.user;

        // Create user document in Firestore
        try {
            await db.collection('users').doc(user.uid).set({
                name: name,
                email: email,
                upiIds: [upi],  // Array to support multiple UPI IDs
                upiId: upi,      // Keep primary UPI for backward compatibility
                balance: 50000,
                createdAt: firebase.firestore.FieldValue.serverTimestamp(),
                isSuspended: false,
                fraudCount: 0,
                pin: null,
                phone: '****7890'
            });

            showToast('Account created successfully!', 'success');
            await loadUserData(user.uid);
        } catch (firestoreError) {
            console.error('Firestore error:', firestoreError);
            // User was created but Firestore failed
            showToast('Account created but Firestore error. Please login.', 'warning');
            showView('loginView');
        }

    } catch (error) {
        console.error('Registration error:', error);
        let errorMsg = 'Registration failed: ';
        switch (error.code) {
            case 'auth/email-already-in-use':
                errorMsg += 'Email already registered';
                break;
            case 'auth/invalid-email':
                errorMsg += 'Invalid email address';
                break;
            case 'auth/weak-password':
                errorMsg += 'Password is too weak';
                break;
            case 'auth/configuration-not-found':
                errorMsg += 'Firebase Auth not enabled. Enable it in Firebase Console';
                const warningEl = document.getElementById('firebaseWarningRegister');
                if (warningEl) warningEl.style.display = 'flex';
                break;
            case 'auth/network-request-failed':
                errorMsg += 'Network error. Please check your internet connection';
                break;
            default:
                errorMsg += error.message;
        }
        showToast(errorMsg, 'error');
    }
}

async function checkUpiExists(upi) {
    try {
        // Search across ALL users and check their upiIds arrays
        const snapshot = await db.collection('users').get();
        
        for (const doc of snapshot.docs) {
            const userData = doc.data();
            const userUpiIds = userData.upiIds || [userData.upiId];
            
            if (userUpiIds.map(u => u.toLowerCase()).includes(upi.toLowerCase())) {
                return true;
            }
        }
        return false;
    } catch (error) {
        console.error('Error checking UPI:', error);
        // If Firestore is not available, allow the UPI (will be checked later)
        if (error.code === 'permission-denied' || error.message.includes('Firestore API has not been used')) {
            console.warn('Firestore not enabled - skipping UPI check');
            return false;
        }
        return false;
    }
}

async function loadUserData(uid) {
    try {
        const userDoc = await db.collection('users').doc(uid).get();

        if (!userDoc.exists) {
            showToast('User data not found - using default', 'warning');
            // Use Firebase Auth user info as fallback
            const user = auth.currentUser;
            currentUser.uid = uid;
            currentUser.email = user.email;
            // Use @sbi format to match Firestore user data format
            currentUser.upiId = user.email.split('@')[0] + '@sbi';
            currentUser.name = user.displayName || user.email.split('@')[0];
            currentUser.balance = 50000;
            currentUser.phone = '****7890';
            currentUser.pin = localStorage.getItem('payguard_pin') || null;
            currentUser.isSuspended = false;

            // Load user-specific transaction history even for fallback
            loadTransactionHistory();
            
            // Also load from Firestore
            await loadTransactionsFromFirestore();
            
            buildContactsFromHistory();
            renderRecentContacts();

            updateUserInfoDisplay();
            updateBalanceDisplay();
            showView('homeView');
            showToast(`Welcome, ${currentUser.name}!`, 'success');
            return;
        }

        const userData = userDoc.data();

        // Check if account is suspended
        if (userData.isSuspended) {
            console.log('🚫 Account is suspended');
            currentUser.isSuspended = true;
            currentUser.name = userData.name;
            showView('suspendedView');
            return;
        }

        // Load user data into currentUser
        currentUser.uid = uid;
        currentUser.email = userData.email;
        currentUser.upiId = userData.upiId;
        currentUser.upiIds = userData.upiIds || [userData.upiId];  // Support multiple UPI IDs
        currentUser.name = userData.name;
        currentUser.balance = userData.balance || 50000;
        currentUser.phone = userData.phone || '****7890';
        currentUser.pin = userData.pin || localStorage.getItem('payguard_pin') || null;
        currentUser.isSuspended = false;

        // Load user-specific transaction history
        loadTransactionHistory();
        
        // Also load transactions from Firestore (sent OR received)
        await loadTransactionsFromFirestore();
        
        // Build contacts from transaction history
        buildContactsFromHistory();
        
        // Render dynamic contacts
        renderRecentContacts();

        // Update UI
        updateUserInfoDisplay();
        updateBalanceDisplay();

        // Show main app
        showView('homeView');
        showToast(`Welcome back, ${userData.name}!`, 'success');

    } catch (error) {
        console.error('Error loading user data:', error);

        // Handle Firestore not enabled or offline
        if (error.code === 'permission-denied' ||
            error.code === 'unauthenticated' ||
            error.message.includes('Firestore API has not been used') ||
            error.message.includes('client is offline') ||
            error.message.includes('Failed to get document')) {
            showFirebaseWarning();
        }
    }
}

async function updateUserInfoDisplay() {
    const userInfoEl = document.getElementById('userInfoDisplay');
    const userNameEl = document.getElementById('userNameDisplay');
    const logoutBtn = document.getElementById('logoutBtn');
    
    if (currentUser.uid) {
        if (userInfoEl) userInfoEl.style.display = 'flex';
        if (logoutBtn) logoutBtn.style.display = 'block';
        if (userNameEl) userNameEl.textContent = currentUser.name || 'User';
    } else {
        if (userInfoEl) userInfoEl.style.display = 'none';
        if (logoutBtn) logoutBtn.style.display = 'none';
    }
    
    // Also update profile view if visible
    await updateProfileDisplay();
}

async function updateProfileDisplay() {
    // Update profile view with current user data
    const profileName = document.getElementById('profileName');
    const profileEmail = document.getElementById('profileEmail');
    const profileUpi = document.getElementById('profileUpi');
    const profileBalance = document.getElementById('profileBalance');
    const profileAvatar = document.getElementById('profileAvatar');
    
    if (profileName) profileName.textContent = currentUser.name || 'User';
    if (profileEmail) profileEmail.textContent = currentUser.email || 'user@email.com';
    if (profileUpi) profileUpi.textContent = currentUser.upiId || 'user@upi';
    if (profileBalance) profileBalance.textContent = `$${(currentUser.balance || 0).toLocaleString()}`;
    if (profileAvatar) profileAvatar.textContent = (currentUser.name || 'U').substring(0, 1).toUpperCase();
    
    // Update trust score display
    await updateTrustScoreDisplay();
    
    // Update trusted contacts count
    updateTrustedContactsCount();
}

async function handleLogout() {
    try {
        await auth.signOut();
        
        // Reset current user
        currentUser = {
            uid: null,
            email: null,
            upiId: null,
            balance: 50000,
            name: 'User',
            pin: localStorage.getItem('payguard_pin') || null,
            phone: '****7890',
            isSuspended: false
        };
        
        updateUserInfoDisplay();
        showToast('Logged out successfully', 'info');
        showView('loginView');
        
    } catch (error) {
        console.error('Logout error:', error);
        showToast('Error logging out', 'error');
    }
}

// ===== SCAMMER DETECTION FUNCTIONS =====

async function checkIfScammer(upiId) {
    try {
        const snapshot = await db.collection('users').where('upiId', '==', upiId).get();
        
        if (snapshot.empty) {
            return { exists: false, isScammer: false };
        }
        
        const userData = snapshot.docs[0].data();
        return {
            exists: true,
            isScammer: userData.isSuspended || false,
            fraudCount: userData.fraudCount || 0,
            name: userData.name || upiId
        };
    } catch (error) {
        console.error('Error checking scammer status:', error);
        
        // Firestore offline - check against demo contacts
        const isDemoContact = userContacts.some(c => c.upi === upiId);
        const isBlacklisted = BLACKLISTED_IDS.includes(upiId.toLowerCase());
        
        if (error.code === 'permission-denied' || 
            error.code === 'unauthenticated' ||
            error.message.includes('Firestore API has not been used') ||
            error.message.includes('client is offline')) {
            
            console.warn('Firestore offline - checking demo contacts only');
            
            if (isDemoContact || isBlacklisted) {
                // Demo contacts and blacklisted IDs are "valid" receivers
                return { 
                    exists: true, 
                    isScammer: isBlacklisted,
                    fraudCount: isBlacklisted ? 3 : 0,
                    name: upiId 
                };
            } else {
                // Unknown UPI - receiver doesn't exist
                return { exists: false, isScammer: false };
            }
        }
        
        return { exists: false, isScammer: false };
    }
}

async function reportFraudulentReceiver(receiverUpi) {
    try {
        const snapshot = await db.collection('users').where('upiId', '==', receiverUpi).get();
        
        if (!snapshot.empty) {
            const userDoc = snapshot.docs[0];
            const userData = userDoc.data();
            const newFraudCount = (userData.fraudCount || 0) + 1;
            
            // If 3+ fraud reports, suspend the account
            const shouldSuspend = newFraudCount >= 3;
            
            await db.collection('users').doc(userDoc.id).update({
                fraudCount: newFraudCount,
                isSuspended: shouldSuspend
            });
            
            if (shouldSuspend) {
                console.log(`🚫 Account ${receiverUpi} has been suspended due to fraud reports`);
            }
        }
    } catch (error) {
        console.error('Error reporting fraud:', error);
    }
}

async function initiatePayment() {
    // Check if account is frozen
    if (!checkAccountStatus()) {
        return;
    }
    
    const amount = parseFloat(document.getElementById('paymentAmount').value);
    const note = document.getElementById('paymentNote').value;
    
    if (amount > currentUser.balance) {
        showToast('Insufficient balance!', 'error');
        return;
    }
    
    // Get receiver based on payment type
    let receiver, receiverType, receiverData;
    
    if (currentPaymentType === 'upi') {
        if (!validatedReceiver) {
            showToast('Please enter a valid UPI ID', 'error');
            return;
        }
        receiver = validatedReceiver.upi;
        receiverType = 'upi';
        receiverData = validatedReceiver;
    } else {
        if (!validatedBankReceiver) {
            showToast('Please enter valid bank details', 'error');
            return;
        }
        receiver = validatedBankReceiver.upi || `${validatedBankReceiver.accountNumber}@${validatedBankReceiver.bankName.toLowerCase()}`;
        receiverType = 'bank';
        receiverData = validatedBankReceiver;
    }
    
    // Check for self-payment using user IDs
    if (receiverData.uid && currentUser.uid === receiverData.uid) {
        showToast('❌ You cannot send money to your own account', 'error');
        return;
    }
    
    // Check if receiver is suspended (scammer)
    if (receiverData.isSuspended || receiverData.verified === false) {
        showScammerBlockModal(receiver, receiverData.name);
        return;
    }
    
    // Step 0: Verify PIN First (Always Required)
    if (!currentUser.pin) {
        showPinSetupModal();
        return;
    }
    
    // Show PIN verification modal
    showPinVerifyModal('Please enter your PIN to continue with payment.', async (pinSuccess) => {
        if (!pinSuccess) {
            showToast('PIN verification cancelled', 'error');
            return;
        }
        
        // PIN verified - continue with fraud check and payment
        await processPaymentAfterPIN(receiver, amount, note, receiverType, receiverData);
    });
}

async function processPaymentAfterPIN(receiver, amount, note, receiverType = 'upi', receiverData = null) {
    // Step 1: Check if receiver is TRUSTED - if trusted, bypass all security checks
    const isTrusted = isTrustedContact(receiver);
    
    if (isTrusted) {
        console.log('✅ Trusted contact - bypassing security checks');
        showLoading(true, 'Processing trusted contact payment...');
        await sleep(800);
        
        pendingTransaction = {
            transaction_id: `TXN_${Date.now()}`,
            sender_id: currentUser.upiId,
            sender_uid: currentUser.uid,
            receiver_id: receiver,
            receiver_type: receiverType,
            receiver_data: receiverData,
            receiver_uid: receiverData?.uid || null,
            amount: amount,
            note: note,
            reason: 'friend', // Trusted contacts default to friend
            timestamp: new Date().toISOString(),
            status: 'pending'
        };
        
        showLoading(false);
        await completePayment();
        return;
    }
    
    // Step 2: Check Blacklist for non-trusted receivers
    showLoading(true, 'Checking security...');
    await sleep(600);
    
    if (BLACKLISTED_IDS.includes(receiver.toLowerCase())) {
        showLoading(false);
        showBlockModal(receiver);
        return;
    }
    
    // Step 3: AI Fraud Detection
    updateLoadingStep('Analyzing with AI...');
    await sleep(800);
    
    const reason = getSelectedTransactionReason();
    
    pendingTransaction = {
        transaction_id: `TXN_${Date.now()}`,
        sender_id: currentUser.upiId,
        sender_uid: currentUser.uid,
        receiver_id: receiver,
        receiver_type: receiverType,
        receiver_data: receiverData,
        receiver_uid: receiverData?.uid || null,
        amount: amount,
        note: note,
        reason: reason,
        timestamp: new Date().toISOString(),
        status: 'pending'
    };
    
    try {
        const result = await checkFraud(receiver, amount);
        pendingTransaction.fraudResult = result;
        
        console.log('🔍 Fraud check result:', result);
        
        updateLoadingStep('Verifying receiver...');
        await sleep(500);
        
        // Check if blacklisted from backend - BLOCK immediately (not even warning)
        if (result.is_blacklisted) {
            console.log('🚫 BLOCKED: Account is blacklisted');
            showLoading(false);
            showBlacklistModal(result);
            return;
        }
        
        // For HIGH risk or large amounts: Show WARNING + Smart Suggestions first
        // Then OTP verification (not direct block)
        const isHighRisk = result.decision === 'BLOCK' || result.risk_level === 'CRITICAL';
        const isLargeAmount = amount >= 10000;
        
        if (isHighRisk || isLargeAmount) {
            console.log('⚠️ HIGH risk/Large amount - showing warning + OTP flow');
            showLoading(false);
            
            // Generate smart suggestions
            const suggestions = generateSmartSuggestions(result, receiver, amount);
            
            // Show warning modal with suggestions
            showHighRiskWarning(result, suggestions, async (proceed) => {
                if (proceed) {
                    // Show OTP modal for final verification
                    showOtpModal();
                    otpCallback = async (verified) => {
                        if (verified) {
                            await completePayment(true); // warning acknowledged
                        } else {
                            showToast('Verification failed. Payment cancelled.', 'error');
                            showView('homeView');
                        }
                    };
                } else {
                    showToast('Payment cancelled by user', 'info');
                    showView('homeView');
                }
            });
            return;
        }
        
        // MEDIUM risk: Show delay modal with countdown
        if (result.decision === 'delay' || (result.fraud_probability > 0.3 && result.fraud_probability <= 0.5)) {
            console.log('⚠️ MEDIUM risk - showing delay modal');
            showLoading(false);
            
            const suggestions = generateSmartSuggestions(result, receiver, amount);
            showDelayModalWithSuggestions(result, suggestions, async (proceed) => {
                if (proceed) {
                    await completePayment(true);
                } else {
                    showToast('Payment cancelled', 'info');
                    showView('homeView');
                }
            });
            return;
        }
        
        // LOW risk: Auto-complete payment immediately
        if (result.decision === 'ALLOW') {
            console.log('✅ LOW risk - auto-completing payment');
            showLoading(false);
            await completePayment();
            return;
        }
        
        // Default: Show confirmation screen
        console.log('⚠️ Showing confirmation');
        showLoading(false);
        showConfirmationView(result);
        
    } catch (error) {
        showLoading(false);
        showToast('Security check failed. Please try again.', 'error');
        console.error(error);
    }
}

// ===== REAL FRAUD DETECTION - CALLS PYTHON BACKEND ML MODEL =====
async function checkFraud(receiver, amount) {
    try {
        // Calculate features for ML model
        const now = new Date();
        const hour = now.getHours();
        
        // Count previous transactions to this receiver
        const recentTxns = transactionHistory.filter(tx => 
            tx.receiver_id === receiver && 
            new Date() - new Date(tx.timestamp) < 24 * 60 * 60 * 1000
        );
        
        const txnCount = recentTxns.length;
        const totalAmountToReceiver = recentTxns.reduce((sum, tx) => sum + tx.amount, 0);
        
        // Calculate balance after transaction
        const senderOldBalance = currentUser.balance;
        const senderNewBalance = senderOldBalance - amount;
        
        // Prepare data for backend
        const requestData = {
            transaction_amount: amount,
            sender_id: currentUser.upiId,
            sender_old_balance: senderOldBalance,
            sender_new_balance: senderNewBalance,
            receiver_id: receiver,
            receiver_old_balance: 0,
            receiver_new_balance: amount,
            transaction_count: txnCount,
            total_amount_to_receiver: totalAmountToReceiver,
            hour: hour,
            day: now.getDay(),
            step: hour + (now.getDay() * 24)
        };
        
        console.log('[ML API Request]', requestData);
        
        // Call backend ML model API
        const response = await fetch('http://localhost:5002/predict', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(requestData)
        });
        
        if (!response.ok) {
            throw new Error(`Backend error: ${response.status}`);
        }
        
        const result = await response.json();
        
        // Log backend response for debugging
        console.log('[ML API Response]', result);
        
        // Handle blacklisted accounts
        if (result.is_blacklisted) {
            return {
                fraud_probability: 0.99,
                risk_level: 'CRITICAL',
                decision: 'BLOCK',
                reasons: result.reasons || ['🚫 This account is marked as SCAM'],
                receiver_profile: null,
                explanation: result.explanation || 'Account is blacklisted',
                is_blacklisted: true
            };
        }
        
        // Use backend response directly (enhanced with fraud reasons)
        const fraudProbability = result.fraud_probability || 0.1;
        const riskLevel = result.risk_level || (fraudProbability > 0.7 ? 'HIGH' : fraudProbability > 0.4 ? 'MEDIUM' : 'LOW');
        
        // Use backend reasons array (Explainable AI)
        const reasons = result.reasons || [result.explanation || 'AI model analyzed transaction'];
        
        return {
            fraud_probability: fraudProbability,
            risk_level: riskLevel,
            decision: result.recommended_action === 'block' ? 'BLOCK' : 
                     result.recommended_action === 'otp_verification' ? 'OTP' : 'ALLOW',
            reasons: reasons,
            receiver_profile: result.receiver_profile || generateReceiverProfile(receiver),
            feedback_summary: result.feedback_summary,
            explanation: result.explanation || null,
            is_blacklisted: false
        };
        
    } catch (error) {
        console.error('ML model API error:', error);
        
        // Fallback: Backend offline - use frontend rule-based detection
        showToast('⚠️ AI backend offline - using local fraud detection', 'warning');
        
        // Check blacklist first
        const blacklistedReceivers = JSON.parse(localStorage.getItem('blacklistedReceivers') || '[]');
        if (blacklistedReceivers.includes(receiver)) {
            return {
                fraud_probability: 0.99,
                risk_level: 'CRITICAL',
                decision: 'BLOCK',
                reasons: ['🚫 Receiver is blacklisted locally'],
                receiver_profile: generateReceiverProfile(receiver),
                explanation: 'This receiver is in your local blacklist',
                is_blacklisted: true
            };
        }
        
        // Frontend rule-based fraud detection
        let fraudProbability = 0.05;
        let riskLevel = 'LOW';
        let decision = 'ALLOW';
        let reasons = ['Local analysis: No major risk detected'];
        
        // Get receiver profile from local data
        const receiverProfile = generateReceiverProfile(receiver);
        const feedbackSummary = receiverProfile.feedback_summary || { scam_reports: 0, scam_ratio: 0 };
        
        // 1. Amount-based rules
        if (amount < 1000) {
            fraudProbability = 0.02;
            reasons = ['Small amount - very low risk'];
        } else if (amount < 10000) {
            fraudProbability = 0.15;
            reasons = ['Moderate amount - standard risk'];
        } else if (amount < 50000) {
            fraudProbability = 0.45;
            riskLevel = 'MEDIUM';
            decision = 'OTP';
            reasons = ['Large transaction - verification required'];
        } else {
            fraudProbability = 0.75;
            riskLevel = 'HIGH';
            decision = 'OTP';
            reasons = ['Very large amount - additional verification needed'];
        }
        
        // 2. Scam reports - MAJOR red flag
        const scamReports = feedbackSummary.scam_reports || 0;
        const scamRatio = feedbackSummary.scam_ratio || 0;
        
        if (scamReports >= 5 && scamRatio > 0.4) {
            fraudProbability = Math.max(fraudProbability, 0.90);
            riskLevel = 'HIGH';
            decision = 'BLOCK';
            reasons.push(`🚨 ${scamReports} fraud reports (${Math.round(scamRatio * 100)}% scam rate)`);
        } else if (scamReports >= 2) {
            fraudProbability = Math.max(fraudProbability, 0.60);
            if (riskLevel === 'LOW') {
                riskLevel = 'MEDIUM';
                decision = 'OTP';
            }
            reasons.push(`⚠️ ${scamReports} fraud reports`);
        }
        
        // 3. Account draining
        if (senderOldBalance > 0 && amount > senderOldBalance * 0.9) {
            fraudProbability = Math.max(fraudProbability, 0.70);
            riskLevel = 'HIGH';
            decision = 'OTP';
            reasons.push('⚠️ Account draining - sending most of your balance');
        }
        
        // 4. New receiver with large amount
        if (receiverProfile.total_transactions === 0 && amount > 5000) {
            fraudProbability = Math.max(fraudProbability, 0.55);
            if (riskLevel === 'LOW') {
                riskLevel = 'MEDIUM';
                decision = 'OTP';
            }
            reasons.push('🆕 New receiver with large amount');
        }
        
        return {
            fraud_probability: fraudProbability,
            risk_level: riskLevel,
            decision: decision,
            reasons: reasons,
            receiver_profile: receiverProfile,
            explanation: reasons.join('. '),
            is_blacklisted: false
        };
    }
}

// Generate risk reasons based on backend response
function generateRiskReasons(receiver, amount, probability) {
    const reasons = [];
    
    // Check for velocity fraud patterns
    const recentTxns = transactionHistory.filter(tx => 
        tx.receiver_id === receiver && 
        new Date() - new Date(tx.timestamp) < 24 * 60 * 60 * 1000
    );
    const recentLargeTxns = recentTxns.filter(tx => tx.amount >= 10000);
    
    if (recentLargeTxns.length >= 3) {
        reasons.push(`⚠️ ${recentLargeTxns.length} large payments to this recipient today`);
    } else if (recentLargeTxns.length >= 2) {
        reasons.push('⚠️ Multiple large payments to same recipient');
    }
    
    // Rapid succession warning
    const veryRecent = recentTxns.filter(tx => 
        new Date() - new Date(tx.timestamp) < 5 * 60 * 1000
    );
    if (veryRecent.length > 0 && amount > 10000) {
        reasons.push('⚠️ Large payment soon after previous transaction');
    }
    
    // Same amount pattern
    const sameAmountCount = recentTxns.filter(tx => 
        Math.abs(tx.amount - amount) < 0.01
    ).length;
    if (sameAmountCount >= 2) {
        reasons.push('⚠️ Repeated identical amounts (suspicious pattern)');
    }
    
    if (!userContacts.some(c => c.upi === receiver)) {
        reasons.push('First transaction with this recipient');
    }
    
    if (amount > 10000) {
        reasons.push('Large transaction amount');
    }
    
    if (amount > 50000) {
        reasons.push('Very large transaction - unusual pattern');
    }
    
    if (amount % 1000 === 0) {
        reasons.push('Round number amount (common in scams)');
    }
    
    const hour = new Date().getHours();
    if (hour < 6 || hour > 22) {
        reasons.push('Transaction during unusual hours');
    }
    
    if (probability > 0.6 && reasons.length === 0) {
        reasons.push('Multiple risk factors detected');
    }
    
    return reasons.length > 0 ? reasons : ['No significant risk factors'];
}

function generateReceiverProfile(receiver) {
    const isKnown = userContacts.some(c => c.upi === receiver);
    
    return {
        total_transactions: isKnown ? Math.floor(Math.random() * 20) + 5 : 0,
        unique_senders: isKnown ? Math.floor(Math.random() * 5) + 1 : 0,
        avg_amount: isKnown ? Math.floor(Math.random() * 5000) + 500 : 0,
        fraud_reports: 0,
        account_age: isKnown ? '6 months' : 'Unknown'
    };
}

// ===== CONFIRMATION VIEW =====
function showConfirmationView(result) {
    showView('confirmationView');
    pendingTransaction.fraudResult = result;
    
    // Update summary
    document.getElementById('summaryReceiver').textContent = pendingTransaction.receiver_id;
    document.getElementById('summaryAmount').textContent = `$${pendingTransaction.amount.toLocaleString()}`;
    
    // Show/hide PIN and OTP steps based on risk level
    const pinStep = document.getElementById('pinStep');
    const otpStep = document.getElementById('otpStep');
    
    // PIN is always completed (verified at start)
    pinStep.style.display = 'flex';
    pinStep.classList.add('completed');
    
    if (result.decision === 'ALLOW') {
        // Low risk: No OTP needed
        otpStep.style.display = 'none';
    } else {
        // Medium/High risk: Show OTP step
        otpStep.style.display = 'flex';
        otpStep.classList.remove('completed');
        otpStep.classList.add('active');
    }
    
    // Update other progress steps
    document.querySelectorAll('.progress-step[data-step="1"]').forEach(s => s.classList.add('completed'));
    document.querySelectorAll('.progress-step[data-step="2"]').forEach(s => s.classList.add('completed'));
    document.querySelectorAll('.progress-step[data-step="3"]').forEach(s => s.classList.add('completed'));
    
    // Render analysis results
    const analysisHtml = `
        <div class="result-row">
            <span class="result-label"><i class="fas fa-shield-alt"></i> Blacklist Check</span>
            <span class="result-value safe">✓ Clear</span>
        </div>
        <div class="result-row">
            <span class="result-label"><i class="fas fa-brain"></i> AI Risk Score</span>
            <span class="result-value ${result.risk_level === 'HIGH' ? 'danger' : result.risk_level === 'MEDIUM' ? 'warning' : 'safe'}">
                ${(result.fraud_probability * 100).toFixed(0)}% ${result.risk_level}
            </span>
        </div>
        <div class="result-row">
            <span class="result-label"><i class="fas fa-user-check"></i> Receiver Status</span>
            <span class="result-value ${result.receiver_profile && result.receiver_profile.total_transactions > 0 ? 'safe' : 'warning'}">
                ${result.receiver_profile && result.receiver_profile.total_transactions > 0 ? 'Known User' : 'New User'}
            </span>
        </div>
        ${result.decision !== 'ALLOW' ? `
        <div class="result-row">
            <span class="result-label"><i class="fas fa-mobile-alt"></i> Verification Required</span>
            <span class="result-value ${result.decision === 'BLOCK' ? 'danger' : 'warning'}">
                ${result.decision === 'BLOCK' ? 'OTP Required (High Risk)' : 'OTP Required'}
            </span>
        </div>
        ` : ''}
    `;
    document.getElementById('analysisResults').innerHTML = analysisHtml;
    
    // Setup action buttons based on decision
    const actionsDiv = document.getElementById('confirmationActions');
    
    if (result.decision === 'BLOCK') {
        actionsDiv.innerHTML = `
            <button class="btn-confirm danger" onclick="handleHighRiskPayment()">
                <i class="fas fa-exclamation-triangle"></i> Review Warning & Enter OTP
            </button>
        `;
    } else if (result.decision === 'OTP') {
        actionsDiv.innerHTML = `
            <button class="btn-confirm warning" onclick="handleMediumRiskPayment()">
                <i class="fas fa-mobile-alt"></i> Enter OTP to Complete
            </button>
        `;
    } else {
        actionsDiv.innerHTML = `
            <button class="btn-confirm success" onclick="handleLowRiskPayment()">
                <i class="fas fa-check"></i> Complete Payment
            </button>
        `;
    }
}

function handleLowRiskPayment() {
    // Low risk: PIN already verified at start, complete directly
    completePayment();
}

function handleMediumRiskPayment() {
    // Medium risk: PIN already verified, just need OTP
    generateOTP();
    showOtpModal();
    otpCallback = (verified) => {
        if (verified) {
            completePayment();
        } else {
            showToast('Verification failed. Payment cancelled.', 'error');
        }
    };
}

function handleHighRiskPayment() {
    // High risk: Show warning first, then OTP (PIN already verified)
    showFraudModal();
}

// ===== HIGH RISK WARNING MODAL =====
function showHighRiskWarning(fraudResult, suggestions, callback) {
    // Use the existing fraudModal but modify it for high risk with suggestions
    const modal = document.getElementById('fraudModal');
    
    // Update title and message
    const title = modal.querySelector('h2');
    const originalTitle = title ? title.textContent : '';
    if (title) title.textContent = '⚠️ Potential Scam Detected';
    
    // Update risk display
    document.getElementById('riskPercent').textContent = `${(fraudResult.fraud_probability * 100).toFixed(0)}%`;
    document.getElementById('riskLabelModal').textContent = `${fraudResult.risk_level} RISK`;
    
    const ring = document.getElementById('riskRing');
    if (ring) ring.className = 'risk-ring ' + (fraudResult.risk_level || 'HIGH').toLowerCase();
    
    // Show reasons
    const reasonsHtml = fraudResult.reasons ? fraudResult.reasons.map(r => `
        <div class="reason-item">
            <i class="fas fa-exclamation-circle"></i>
            <span>${r}</span>
        </div>
    `).join('') : '';
    document.getElementById('warningReasons').innerHTML = reasonsHtml;
    
    // Add smart suggestions
    let suggestionsHtml = '';
    if (suggestions && suggestions.length > 0) {
        suggestionsHtml = `
            <div style="background: rgba(245, 158, 11, 0.1); border-left: 4px solid #f59e0b; padding: 12px; border-radius: 8px; margin: 16px 0;">
                <h4 style="margin: 0 0 8px 0; color: #f59e0b; font-size: 14px;">
                    <i class="fas fa-lightbulb"></i> Smart Suggestions
                </h4>
                ${suggestions.map(s => `
                    <div style="display: flex; align-items: center; gap: 8px; margin: 6px 0; font-size: 13px;">
                        <i class="fas ${s.icon}" style="color: ${s.type === 'danger' ? '#dc2626' : s.type === 'warning' ? '#f59e0b' : '#3b82f6'};"></i>
                        <span>${s.message}</span>
                    </div>
                `).join('')}
            </div>
        `;
    }
    
    // Update receiver profile with suggestions
    const profileContainer = document.getElementById('receiverProfileModal');
    if (profileContainer) {
        const existingProfile = profileContainer.innerHTML;
        profileContainer.innerHTML = suggestionsHtml + existingProfile;
    }
    
    // Update buttons
    const proceedBtn = document.getElementById('fraudProceedBtn');
    const cancelBtn = document.getElementById('fraudCancelBtn');
    
    if (proceedBtn) {
        proceedBtn.textContent = 'I Understand, Continue with OTP';
        proceedBtn.onclick = () => {
            modal.style.display = 'none';
            // Reset title
            if (title) title.textContent = originalTitle;
            callback(true);
        };
    }
    
    if (cancelBtn) {
        cancelBtn.onclick = () => {
            modal.style.display = 'none';
            // Reset title
            if (title) title.textContent = originalTitle;
            callback(false);
        };
    }
    
    modal.style.display = 'flex';
}

// ===== DELAY MODAL WITH SUGGESTIONS =====
function showDelayModalWithSuggestions(fraudResult, suggestions, callback) {
    const modal = document.getElementById('delayModal');
    const countdownEl = document.getElementById('delayCountdown');
    const btnTimerEl = document.getElementById('delayBtnTimer');
    const proceedBtn = document.getElementById('delayProceedBtn');
    const cancelBtn = document.getElementById('delayCancelBtn');
    const reasonsEl = document.getElementById('delayReasons');
    
    // Add smart suggestions to reasons
    let content = '';
    if (suggestions && suggestions.length > 0) {
        content += `
            <div style="background: rgba(59, 130, 246, 0.1); border-left: 4px solid #3b82f6; padding: 12px; border-radius: 8px; margin-bottom: 12px;">
                <h4 style="margin: 0 0 8px 0; color: #3b82f6; font-size: 13px;">
                    <i class="fas fa-lightbulb"></i> Smart Suggestions
                </h4>
                ${suggestions.map(s => `
                    <div style="display: flex; align-items: center; gap: 8px; margin: 4px 0; font-size: 12px;">
                        <i class="fas ${s.icon}" style="color: ${s.type === 'danger' ? '#dc2626' : s.type === 'warning' ? '#f59e0b' : '#3b82f6'};"></i>
                        <span>${s.message}</span>
                    </div>
                `).join('')}
            </div>
        `;
    }
    
    if (fraudResult.reasons && fraudResult.reasons.length > 0) {
        content += '<ul>' + fraudResult.reasons.map(r => `<li>${r}</li>`).join('') + '</ul>';
    }
    
    if (reasonsEl) reasonsEl.innerHTML = content;
    
    modal.style.display = 'flex';
    let seconds = 10;
    
    if (proceedBtn) proceedBtn.disabled = true;
    if (btnTimerEl) btnTimerEl.textContent = `(${seconds}s)`;
    if (countdownEl) countdownEl.textContent = seconds;
    
    const timer = setInterval(() => {
        seconds--;
        if (countdownEl) countdownEl.textContent = seconds;
        if (btnTimerEl) btnTimerEl.textContent = `(${seconds}s)`;
        
        if (seconds <= 0) {
            clearInterval(timer);
            if (proceedBtn) proceedBtn.disabled = false;
            if (btnTimerEl) btnTimerEl.textContent = '';
            if (countdownEl) {
                countdownEl.textContent = '✓';
                countdownEl.style.color = '#22c55e';
            }
        }
    }, 1000);
    
    if (proceedBtn) {
        proceedBtn.onclick = () => {
            clearInterval(timer);
            modal.style.display = 'none';
            if (countdownEl) countdownEl.style.color = '';
            callback(true);
        };
    }
    
    if (cancelBtn) {
        cancelBtn.onclick = () => {
            clearInterval(timer);
            modal.style.display = 'none';
            if (countdownEl) countdownEl.style.color = '';
            callback(false);
        };
    }
}

// ===== MODALS =====
function showFraudModal() {
    const modal = document.getElementById('fraudModal');
    const result = pendingTransaction.fraudResult;
    
    document.getElementById('riskPercent').textContent = `${(result.fraud_probability * 100).toFixed(0)}%`;
    document.getElementById('riskLabelModal').textContent = `${result.risk_level} RISK`;
    
    const ring = document.getElementById('riskRing');
    ring.className = 'risk-ring ' + result.risk_level.toLowerCase();
    
    // Show reasons
    const reasonsHtml = result.reasons.map(r => `
        <div class="reason-item">
            <i class="fas fa-exclamation-circle"></i>
            <span>${r}</span>
        </div>
    `).join('');
    document.getElementById('warningReasons').innerHTML = reasonsHtml;
    
    // Show receiver profile with enhanced info
    const profile = result.receiver_profile;
    const feedback = result.feedback_summary;
    
    let profileHtml = '<div style="background: var(--bg); padding: 12px; border-radius: 8px; margin-top: 16px;">';
    profileHtml += '<p style="font-size: 12px; color: var(--text-muted); margin-bottom: 8px;">RECEIVER RISK PROFILE</p>';
    
    if (profile) {
        const riskColor = profile.risk_score > 0.7 ? 'var(--danger)' : profile.risk_score > 0.4 ? 'orange' : 'var(--success)';
        profileHtml += `<p style="font-size: 14px; margin-bottom: 4px;"><strong>${profile.total_transactions || 0}</strong> past transactions</p>`;
        profileHtml += `<p style="font-size: 14px; margin-bottom: 4px;"><strong>${profile.unique_senders || 0}</strong> unique senders</p>`;
        profileHtml += `<p style="font-size: 14px; color: ${riskColor};">Risk Score: ${(profile.risk_score * 100).toFixed(0)}%</p>`;
        
        // Show fraud reports if any
        if (profile.fraud_reports > 0) {
            profileHtml += `<p style="font-size: 14px; color: var(--danger); margin-top: 8px;"><i class="fas fa-flag"></i> ${profile.fraud_reports} fraud reports</p>`;
        }
    } else {
        profileHtml += '<p style="font-size: 14px;">New receiver - limited data</p>';
    }
    
    // Show feedback summary if available
    if (feedback && feedback.scam_reports > 0) {
        profileHtml += `<p style="font-size: 14px; color: var(--danger); margin-top: 8px;"><i class="fas fa-user-times"></i> ${feedback.scam_reports} users marked as scam</p>`;
    }
    
    profileHtml += '</div>';
    document.getElementById('receiverProfileModal').innerHTML = profileHtml;
    
    modal.style.display = 'flex';
}

function closeFraudModal() {
    document.getElementById('fraudModal').style.display = 'none';
}

function proceedDespiteWarning() {
    closeFraudModal();
    // High risk: PIN already verified, just need OTP after warning
    generateOTP();
    showOtpModal();
    otpCallback = (verified) => {
        if (verified) {
            completePayment(true); // warning_acknowledged = true
        } else {
            showToast('Verification failed. Payment cancelled.', 'error');
            showView('homeView');
        }
    };
}

function showBlockModal(receiver) {
    document.getElementById('blockModal').style.display = 'flex';
    document.getElementById('blockReasons').innerHTML = `
        <div class="reason-item">
            <i class="fas fa-ban"></i>
            <span>Account "${receiver}" is in our blacklist database</span>
        </div>
        <div class="reason-item">
            <i class="fas fa-flag"></i>
            <span>Multiple fraud reports received</span>
        </div>
    `;
}

function showScammerBlockModal(receiver, name) {
    // Create and show scammer block modal
    const modal = document.createElement('div');
    modal.id = 'scammerBlockModal';
    modal.className = 'modal-overlay';
    modal.style.display = 'flex';
    modal.innerHTML = `
        <div class="modal-content block-modal" style="max-width: 320px;">
            <div class="modal-header">
                <div class="block-icon" style="background: var(--danger);">
                    <i class="fas fa-ban"></i>
                </div>
                <h2 style="color: var(--danger);">Scammer Detected!</h2>
            </div>
            <div class="modal-body">
                <p style="text-align: center; margin-bottom: 16px;">
                    <strong style="color: var(--danger);">${name || receiver}</strong> has been identified as a <strong style="color: var(--danger);">SCAMMER</strong>.
                </p>
                <div class="warning-reasons" style="margin-bottom: 16px;">
                    <div class="reason-item">
                        <i class="fas fa-exclamation-triangle" style="color: var(--danger);"></i>
                        <span>Account suspended due to fraudulent activity</span>
                    </div>
                    <div class="reason-item">
                        <i class="fas fa-shield-alt" style="color: var(--danger);"></i>
                        <span>Multiple fraud reports from users</span>
                    </div>
                    <div class="reason-item">
                        <i class="fas fa-lock" style="color: var(--danger);"></i>
                        <span>Payment blocked for your protection</span>
                    </div>
                </div>
                <p style="font-size: 13px; color: var(--text-muted); text-align: center;">
                    This account cannot receive any payments. Please do not attempt to send money to this user.
                </p>
            </div>
            <div class="modal-footer">
                <button class="btn-primary" onclick="closeScammerBlockModal()" style="background: var(--danger);">
                    <i class="fas fa-shield-alt"></i> Protected - Go Back
                </button>
            </div>
        </div>
    `;
    
    document.body.appendChild(modal);
}

function closeScammerBlockModal() {
    const modal = document.getElementById('scammerBlockModal');
    if (modal) modal.remove();
    showView('paymentView');
}

function showReceiverNotFoundModal(receiver) {
    // Create and show receiver not found modal
    const modal = document.createElement('div');
    modal.id = 'receiverNotFoundModal';
    modal.className = 'modal-overlay';
    modal.style.display = 'flex';
    modal.innerHTML = `
        <div class="modal-content block-modal" style="max-width: 320px;">
            <div class="modal-header">
                <div class="block-icon" style="background: var(--warning);">
                    <i class="fas fa-user-slash"></i>
                </div>
                <h2 style="color: var(--warning);">Receiver Not Found</h2>
            </div>
            <div class="modal-body">
                <p style="text-align: center; margin-bottom: 16px;">
                    The UPI ID <strong style="color: var(--text-primary);">${receiver}</strong> does not exist in our system.
                </p>
                <div class="warning-reasons" style="margin-bottom: 16px;">
                    <div class="reason-item">
                        <i class="fas fa-times-circle" style="color: var(--danger);"></i>
                        <span>No account found with this UPI ID</span>
                    </div>
                    <div class="reason-item">
                        <i class="fas fa-info-circle" style="color: var(--info);"></i>
                        <span>Please check the UPI ID and try again</span>
                    </div>
                    <div class="reason-item">
                        <i class="fas fa-shield-alt" style="color: var(--primary);"></i>
                        <span>Payment blocked for security</span>
                    </div>
                </div>
                <p style="font-size: 13px; color: var(--text-muted); text-align: center;">
                    Make sure the receiver has registered with PayGuard.
                </p>
            </div>
            <div class="modal-footer">
                <button class="btn-primary" onclick="closeReceiverNotFoundModal()" style="background: var(--warning);">
                    <i class="fas fa-arrow-left"></i> Go Back
                </button>
            </div>
        </div>
    `;
    
    document.body.appendChild(modal);
}

function closeReceiverNotFoundModal() {
    const modal = document.getElementById('receiverNotFoundModal');
    if (modal) modal.remove();
    showView('paymentView');
}

function showBlacklistModal(result) {
    const modal = document.getElementById('blockModal');
    const reasonsDiv = document.getElementById('blockReasons');
    
    // Update modal content with blacklist message
    const blockMessage = modal.querySelector('.block-message');
    if (blockMessage) {
        blockMessage.innerHTML = `This account has been <strong>marked as SCAM</strong> in our blacklist.<br><br>
        <span style="color: var(--danger); font-size: 14px;">
        Our system automatically blacklists accounts with multiple fraud reports.</span>`;
    }
    
    // Show fraud reasons
    if (result.reasons && result.reasons.length > 0) {
        reasonsDiv.innerHTML = result.reasons.map(r => `
            <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
                <i class="fas fa-exclamation-circle" style="color: var(--danger);"></i>
                <span>${r}</span>
            </div>
        `).join('');
    } else {
        reasonsDiv.innerHTML = '<p style="color: var(--text-muted);">Account restricted due to suspicious activity.</p>';
    }
    
    modal.style.display = 'flex';
}

function closeBlockModal() {
    document.getElementById('blockModal').style.display = 'none';
    showView('paymentView');
}

function showOtpModal() {
    document.getElementById('otpModal').style.display = 'flex';
    
    // Update progress: PIN completed, OTP active
    document.querySelectorAll('.progress-step[data-step="4"]').forEach(s => {
        s.classList.remove('active');
        s.classList.add('completed');
    });
    document.querySelectorAll('.progress-step[data-step="5"]').forEach(s => s.classList.add('active'));
    
    // Auto-focus first input
    setTimeout(() => {
        document.querySelector('.otp-digit[data-index="0"]').focus();
    }, 100);
}

function closeOtpModal() {
    document.getElementById('otpModal').style.display = 'none';
    // Remove OTP popup if still visible
    const otpPopup = document.getElementById('otpPopup');
    if (otpPopup) otpPopup.remove();
    clearInterval(otpTimerInterval);
}

function setupOtpInputs() {
    const inputs = document.querySelectorAll('.otp-digit');
    
    inputs.forEach((input, index) => {
        input.addEventListener('input', (e) => {
            if (e.target.value.length === 1 && index < inputs.length - 1) {
                inputs[index + 1].focus();
            }
        });
        
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Backspace' && !e.target.value && index > 0) {
                inputs[index - 1].focus();
            }
        });
    });
}

// ===== PAYMENT COMPLETION =====
async function completePayment(warningAcknowledged = false) {
    console.log('💰 Starting payment process...', pendingTransaction);
    
    const amount = pendingTransaction.amount;
    const receiverData = pendingTransaction.receiver_data;
    
    // First, show emergency cancel modal with "processing" status
    // This gives user 10 seconds to cancel before money actually moves
    showEmergencyCancelModal({
        amount: amount,
        receiver: pendingTransaction.receiver_id,
        reason: pendingTransaction.reason
    }, 10, async (cancelled) => {
        if (cancelled) {
            // User cancelled - don't transfer money
            console.log('❌ Payment cancelled by user during processing window');
            showToast('Payment cancelled', 'info');
            showResultView(false, { 
                transaction_id: pendingTransaction.transaction_id,
                amount: amount,
                receiver_id: pendingTransaction.receiver_id,
                status: 'cancelled',
                timestamp: new Date().toISOString()
            });
            resetPaymentForm();
            return;
        }
        
        // User didn't cancel - proceed with actual money transfer
        console.log('✅ Processing window closed, proceeding with transfer...');
        
        try {
            // Perform real money transfer in Firebase
            if (currentUser.uid && receiverData && receiverData.uid) {
                // Use Firestore transaction for atomic transfer
                const senderRef = db.collection('users').doc(currentUser.uid);
                const receiverRef = db.collection('users').doc(receiverData.uid);
                
                await db.runTransaction(async (transaction) => {
                    const senderDoc = await transaction.get(senderRef);
                    const receiverDoc = await transaction.get(receiverRef);
                    
                    if (!senderDoc.exists) {
                        throw new Error('Sender not found');
                    }
                    if (!receiverDoc.exists) {
                        throw new Error('Receiver not found');
                    }
                    
                    const senderBalance = senderDoc.data().balance || 50000;
                    const receiverBalance = receiverDoc.data().balance || 50000;
                    
                    if (senderBalance < amount) {
                        throw new Error('Insufficient balance');
                    }
                    
                    // Transfer money
                    transaction.update(senderRef, { 
                        balance: senderBalance - amount,
                        last_transaction: new Date().toISOString()
                    });
                    transaction.update(receiverRef, { 
                        balance: receiverBalance + amount,
                        last_transaction: new Date().toISOString()
                    });
                });
                
                console.log('✅ Money transferred in Firebase');
                
                // Update local balance
                currentUser.balance -= amount;
            } else {
                // Cannot transfer - receiver UID missing
                console.error('❌ Cannot transfer: Receiver UID missing');
                showToast('Payment failed: Receiver account not found in system', 'error');
                showResultView(false, { 
                    transaction_id: pendingTransaction.transaction_id,
                    amount: amount,
                    receiver_id: pendingTransaction.receiver_id,
                    status: 'failed',
                    error: 'Receiver account not found',
                    timestamp: new Date().toISOString()
                });
                resetPaymentForm();
                return;
            }
            
            updateBalanceDisplay();
            
        } catch (error) {
            console.error('❌ Transfer failed:', error);
            showToast('Transfer failed: ' + error.message, 'error');
            return;
        }
        
        // Record transaction in Firestore
        const transactionRecord = {
            transaction_id: pendingTransaction.transaction_id,
            sender_id: currentUser.upiId,
            sender_uid: currentUser.uid,
            sender_name: currentUser.name,
            receiver_id: pendingTransaction.receiver_id,
            receiver_uid: receiverData?.uid || null,
            receiver_name: receiverData?.name || pendingTransaction.receiver_id,
            amount: amount,
            type: pendingTransaction.receiver_type || 'upi',
            note: pendingTransaction.note,
            status: 'completed',
            warning_acknowledged: warningAcknowledged,
            timestamp: new Date().toISOString(),
            completed_at: new Date().toISOString()
        };
        
        // Save to Firestore
        try {
            await db.collection('transactions').add(transactionRecord);
            console.log('✅ Transaction saved to Firestore');
        } catch (error) {
            console.warn('⚠️ Failed to save to Firestore:', error);
        }
        
        // Add to local history
        transactionHistory.unshift(transactionRecord);
        saveTransactionHistory();
        
        // Show success
        showResultView(true, transactionRecord);
        
        // Reset
        resetPaymentForm();
    });
}

async function reverseTransaction(transactionRecord) {
    console.log('[Emergency Cancel] Reversing transaction:', transactionRecord);
    
    let receiverUid = transactionRecord.receiver_uid;
    
    // If receiver_uid is missing, try to find it from the UPI ID
    if (!receiverUid && transactionRecord.receiver_id) {
        try {
            const upiId = transactionRecord.receiver_id.toLowerCase();
            const usersSnapshot = await db.collection('users')
                .where('upiId', '==', upiId)
                .limit(1)
                .get();
            
            if (!usersSnapshot.empty) {
                receiverUid = usersSnapshot.docs[0].id;
                console.log('[Emergency Cancel] Found receiver UID:', receiverUid);
            }
        } catch (e) {
            console.error('[Emergency Cancel] Error finding receiver UID:', e);
        }
    }
    
    // Reverse the money transfer
    if (currentUser.uid && receiverUid) {
        try {
            const senderRef = db.collection('users').doc(currentUser.uid);
            const receiverRef = db.collection('users').doc(receiverUid);
            
            await db.runTransaction(async (transaction) => {
                const senderDoc = await transaction.get(senderRef);
                const receiverDoc = await transaction.get(receiverRef);
                
                const senderBalance = senderDoc.data().balance || 50000;
                const receiverBalance = receiverDoc.data().balance || 50000;
                
                // Reverse: add back to sender, subtract from receiver
                transaction.update(senderRef, { 
                    balance: senderBalance + transactionRecord.amount,
                    last_transaction: new Date().toISOString()
                });
                transaction.update(receiverRef, { 
                    balance: Math.max(0, receiverBalance - transactionRecord.amount),
                    last_transaction: new Date().toISOString()
                });
            });
            
            // Update local balance
            currentUser.balance += transactionRecord.amount;
            updateBalanceDisplay();
            console.log('[Emergency Cancel] Money reversed successfully');
        } catch (error) {
            console.error('[Emergency Cancel] Error reversing money:', error);
        }
    } else {
        console.error('[Emergency Cancel] Cannot reverse: missing UIDs', {
            senderUid: currentUser.uid,
            receiverUid: transactionRecord.receiver_uid
        });
    }
    
    // Update transaction status in Firestore
    try {
        const txQuery = await db.collection('transactions')
            .where('transaction_id', '==', transactionRecord.transaction_id)
            .limit(1)
            .get();
        
        if (!txQuery.empty) {
            await txQuery.docs[0].ref.update({
                status: 'cancelled',
                cancelled_at: new Date().toISOString()
            });
            console.log('[Emergency Cancel] Transaction marked as cancelled');
        }
    } catch (error) {
        console.error('[Emergency Cancel] Error updating transaction:', error);
    }
}

function resetPaymentForm() {
    // Clear UPI section
    document.getElementById('receiverUpi').value = '';
    document.getElementById('upiValidationIcon').style.display = 'none';
    document.getElementById('upiInvalidIcon').style.display = 'none';
    document.getElementById('receiverInfo').style.display = 'none';
    document.getElementById('upiValidationMsg').textContent = '';
    validatedReceiver = null;
    
    // Clear bank section
    document.getElementById('bankAccountNumber').value = '';
    document.getElementById('bankIfsc').value = '';
    document.getElementById('bankName').value = '';
    document.getElementById('bankReceiverInfo').style.display = 'none';
    document.getElementById('bankValidationMsg').textContent = '';
    validatedBankReceiver = null;
    
    // Clear common fields
    document.getElementById('paymentAmount').value = '';
    document.getElementById('paymentNote').value = '';
    
    // Clear transaction reason
    resetTransactionReason();
    
    // Hide trust section
    const trustSection = document.getElementById('trustSection');
    if (trustSection) trustSection.style.display = 'none';
    
    // Show reason section again
    const reasonSection = document.querySelector('.reason-section');
    if (reasonSection) reasonSection.style.display = 'block';
    
    updatePayButton();
}

function showResultView(success, transaction) {
    console.log('🎉 Showing result view:', success ? 'SUCCESS' : 'FAILED');
    showView('resultView');
    
    const icon = document.getElementById('resultIcon');
    const title = document.getElementById('resultTitle');
    const message = document.getElementById('resultMessage');
    const details = document.getElementById('resultDetails');
    const feedbackSection = document.getElementById('feedbackSection');
    
    if (success) {
        icon.className = 'result-icon success';
        icon.innerHTML = '<i class="fas fa-check-circle"></i>';
        title.textContent = 'Payment Successful!';
        message.textContent = `Sent $${transaction.amount.toLocaleString()} to ${transaction.receiver_id}`;
        
        details.innerHTML = `
            <div class="summary-row">
                <span>Transaction ID</span>
                <strong>${transaction.transaction_id}</strong>
            </div>
            <div class="summary-row">
                <span>Date & Time</span>
                <strong>${new Date().toLocaleString()}</strong>
            </div>
            <div class="summary-row">
                <span>Payment Mode</span>
                <strong>PayGuard Wallet</strong>
            </div>
        `;
        
        // Show feedback option - BUT hide for trusted contacts
        // Trusted contacts don't need feedback since they're pre-verified
        const isTrusted = isTrustedContact(transaction.receiver_id);
        if (isTrusted) {
            feedbackSection.style.display = 'none';
            message.textContent += ' (Trusted Contact)';
        } else {
            feedbackSection.style.display = 'block';
        }
    } else {
        icon.className = 'result-icon error';
        icon.innerHTML = '<i class="fas fa-times-circle"></i>';
        title.textContent = 'Payment Failed';
        message.textContent = 'Transaction could not be completed';
        details.innerHTML = '';
        feedbackSection.style.display = 'none';
    }
}

async function submitFeedback(feedback) {
    const transaction = transactionHistory[0];
    
    try {
        const response = await fetch(`${API_BASE_URL}/feedback`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                transaction_id: transaction.transaction_id,
                feedback_type: feedback,  // 'safe' or 'scam'
                receiver_id: transaction.receiver_id,
                user_id: currentUser.upiId,
                notes: `User reported transaction as ${feedback}`
            })
        });
        
        const result = await response.json();
        
        if (result.success) {
            let message = result.message || 'Thank you for your feedback!';
            
            // Show auto-blacklist notification
            if (result.auto_blacklisted) {
                message = '🚫 Receiver automatically blacklisted! 5+ scam reports received.';
                showToast(message, 'error');
            } else {
                showToast(message, 'success');
            }
            
            console.log('[Feedback] Scam count:', result.scam_count, 'Safe count:', result.safe_count);
        } else {
            showToast('Feedback recorded', 'info');
        }
        
        document.getElementById('feedbackSection').style.display = 'none';
        
    } catch (error) {
        console.error('Feedback error:', error);
        showToast('Feedback recorded locally', 'success');
        document.getElementById('feedbackSection').style.display = 'none';
    }
}

// ===== TRANSACTION HISTORY =====
function renderMiniTransactions() {
    const container = document.getElementById('miniTransactionList');
    const recent = transactionHistory.slice(0, 3);
    
    console.log(`[renderMini] Current user: ${currentUser?.upiId}, Total txs: ${transactionHistory.length}`);
    
    if (recent.length === 0) {
        container.innerHTML = '<p style="text-align: center; color: var(--text-muted); padding: 20px;">No transactions yet</p>';
        return;
    }
    
    container.innerHTML = recent.map(tx => {
        // Add null checks
        if (!tx || !tx.sender_id || !tx.receiver_id) {
            console.warn('Invalid transaction data:', tx);
            return '';
        }
        
        const isSent = tx.sender_id === currentUser.upiId;
        const isCancelled = tx.status === 'cancelled';
        console.log(`[renderMini] Tx: ${tx.sender_id} → ${tx.receiver_id}, isSent: ${isSent}, status: ${tx.status}, currentUser: ${currentUser?.upiId}`);
        const otherPartyUpi = isSent ? tx.receiver_id : tx.sender_id;
        const contact = userContacts.find(c => c.upi === otherPartyUpi);
        const name = contact ? contact.name : otherPartyUpi;
        const initials = contact ? contact.avatar : (name ? name.substring(0, 2).toUpperCase() : '??');
        const color = contact ? contact.color : 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)';
        const dateStr = tx.timestamp ? new Date(tx.timestamp).toLocaleDateString() : 'Unknown';
        
        // For cancelled transactions: yellow color, no +/- signs
        const amountClass = isCancelled ? 'cancelled' : (isSent ? 'sent' : 'received');
        const amountPrefix = isCancelled ? '' : (isSent ? '-' : '+');
        const avatarClass = isCancelled ? 'cancelled' : (isSent ? 'sent' : 'received');
        const statusBadge = isCancelled ? '<span class="tx-status cancelled">CANCELLED</span>' : 
                           (tx.fraudResult ? `<span class="tx-risk ${tx.fraudResult.risk_level.toLowerCase()}">${tx.fraudResult.risk_level}</span>` : '');
        
        return `
            <div class="transaction-item ${isCancelled ? 'cancelled' : ''}">
                <div class="tx-avatar ${avatarClass}" style="background: ${color};">
                    <span>${initials}</span>
                </div>
                <div class="tx-details">
                    <div class="tx-name">${name || 'Unknown'}</div>
                    <div class="tx-info">${dateStr}</div>
                </div>
                <div class="tx-amount">
                    <div class="amount ${amountClass}">
                        ${amountPrefix}$${tx.amount.toLocaleString()}
                    </div>
                    ${statusBadge}
                </div>
            </div>
        `;
    }).join('');
}

function renderFullHistory(filter = 'all') {
    const container = document.getElementById('fullHistoryList');
    let filtered = transactionHistory;
    
    if (filter === 'sent') {
        filtered = transactionHistory.filter(tx => tx.sender_id === currentUser.upiId);
    } else if (filter === 'received') {
        filtered = transactionHistory.filter(tx => tx.receiver_id === currentUser.upiId);
    }
    
    if (filtered.length === 0) {
        container.innerHTML = '<p style="text-align: center; color: var(--text-muted); padding: 40px;">No transactions found</p>';
        return;
    }
    
    container.innerHTML = filtered.map(tx => {
        const isSent = tx.sender_id === currentUser.upiId;
        const isCancelled = tx.status === 'cancelled';
        const otherParty = isSent ? tx.receiver_id : tx.sender_id;
        
        // For cancelled transactions: yellow color, no +/- signs
        const amountClass = isCancelled ? 'cancelled' : (isSent ? 'sent' : 'received');
        const amountPrefix = isCancelled ? '' : (isSent ? '-' : '+');
        const avatarClass = isCancelled ? 'cancelled' : (isSent ? 'sent' : 'received');
        const iconClass = isCancelled ? 'fa-undo' : (isSent ? 'fa-arrow-up' : 'fa-arrow-down');
        const statusBadge = isCancelled ? '<span class="tx-status cancelled">CANCELLED</span>' : 
                           (tx.fraudResult ? `<span class="tx-risk ${tx.fraudResult.risk_level.toLowerCase()}">${tx.fraudResult.risk_level} Risk</span>` : '');
        
        return `
            <div class="transaction-item ${isCancelled ? 'cancelled' : ''}" style="border-bottom: 1px solid var(--border);">
                <div class="tx-avatar ${avatarClass}">
                    <i class="fas ${iconClass}"></i>
                </div>
                <div class="tx-details">
                    <div class="tx-name">${otherParty}</div>
                    <div class="tx-info">${new Date(tx.timestamp).toLocaleString()}</div>
                </div>
                <div class="tx-amount">
                    <div class="amount ${amountClass}">
                        ${amountPrefix}$${tx.amount.toLocaleString()}
                    </div>
                    ${statusBadge}
                </div>
            </div>
        `;
    }).join('');
}

function updateHistoryStats() {
    const sent = transactionHistory.filter(tx => tx.sender_id === currentUser.upiId);
    const received = transactionHistory.filter(tx => tx.receiver_id === currentUser.upiId);
    
    const totalSent = sent.reduce((sum, tx) => sum + tx.amount, 0);
    const totalReceived = received.reduce((sum, tx) => sum + tx.amount, 0);
    const fraudAlerts = transactionHistory.filter(tx => 
        tx.fraudResult && tx.fraudResult.risk_level !== 'LOW'
    ).length;
    
    document.getElementById('totalSent').textContent = `$${totalSent.toLocaleString()}`;
    document.getElementById('totalReceived').textContent = `$${totalReceived.toLocaleString()}`;
    document.getElementById('fraudAlerts').textContent = fraudAlerts;
}

// ===== UTILITIES =====
function showLoading(show, text = 'Securing transaction...') {
    const overlay = document.getElementById('loadingOverlay');
    const loadingText = document.getElementById('loadingText');
    
    loadingText.textContent = text;
    overlay.style.display = show ? 'flex' : 'none';
}

function updateLoadingStep(text) {
    document.getElementById('loadingText').textContent = text;
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

function showToast(message, type = 'success') {
    const container = document.getElementById('toastContainer');
    
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    
    const icon = type === 'success' ? 'fa-check-circle' : 
                 type === 'error' ? 'fa-times-circle' : 'fa-exclamation-circle';
    
    toast.innerHTML = `
        <i class="fas ${icon}"></i>
        <span class="toast-message">${message}</span>
    `;
    
    container.appendChild(toast);
    
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(-20px)';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

// ===== RENDER CONTACTS =====
function renderRecentContacts() {
    const container = document.getElementById('recentContacts');
    if (!container) return;
    
    // Clear existing contacts
    container.innerHTML = '';
    
    // If no contacts yet, show a message
    if (userContacts.length === 0) {
        container.innerHTML = `
            <div style="text-align: center; padding: 20px; color: var(--text-muted); font-size: 14px;">
                <i class="fas fa-users" style="font-size: 24px; margin-bottom: 8px; display: block;"></i>
                No recent contacts yet.<br>Start making payments to see contacts here.
            </div>
        `;
        return;
    }
    
    // Render contacts from history
    userContacts.forEach(contact => {
        const contactEl = document.createElement('div');
        contactEl.className = 'contact-item';
        contactEl.setAttribute('data-upi', contact.upi);
        contactEl.onclick = () => selectContact(contact.upi);
        
        contactEl.innerHTML = `
            <div class="contact-avatar" style="background: ${contact.color};">
                <span>${contact.avatar}</span>
            </div>
            <span class="contact-name">${contact.name}</span>
        `;
        
        container.appendChild(contactEl);
    });
}

// ===== PROFILE FUNCTIONS =====
function showEditProfileModal() {
    // Create profile edit modal
    const modal = document.createElement('div');
    modal.id = 'editProfileModal';
    modal.className = 'modal-overlay';
    modal.style.display = 'flex';
    modal.innerHTML = `
        <div class="modal-content" style="max-width: 360px;">
            <div class="modal-header">
                <div class="block-icon" style="background: var(--primary); margin: 0 auto 16px;">
                    <i class="fas fa-user-edit"></i>
                </div>
                <h2>Edit Profile</h2>
                <p style="font-size: 14px; color: var(--text-muted); margin-top: 8px;">
                    Update your account details
                </p>
            </div>
            <div class="modal-body">
                <div class="form-group" style="margin-bottom: 16px;">
                    <label style="display: block; font-size: 13px; color: var(--text-muted); margin-bottom: 6px;">
                        Display Name
                    </label>
                    <input type="text" id="editName" class="form-input" value="${currentUser.name || ''}" placeholder="Enter your name"
                        style="width: 100%; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 15px;">
                </div>
                <div class="form-group" style="margin-bottom: 16px;">
                    <label style="display: block; font-size: 13px; color: var(--text-muted); margin-bottom: 6px;">
                        Current Password (required for changes)
                    </label>
                    <input type="password" id="currentPassword" class="form-input" placeholder="Enter current password"
                        style="width: 100%; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 15px;">
                </div>
                <div class="form-group" style="margin-bottom: 16px;">
                    <label style="display: block; font-size: 13px; color: var(--text-muted); margin-bottom: 6px;">
                        New Password (leave blank to keep current)
                    </label>
                    <input type="password" id="newPassword" class="form-input" placeholder="Enter new password (min 6 chars)"
                        style="width: 100%; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 15px;">
                </div>
                <div class="form-group" style="margin-bottom: 16px;">
                    <label style="display: block; font-size: 13px; color: var(--text-muted); margin-bottom: 6px;">
                        Confirm New Password
                    </label>
                    <input type="password" id="confirmNewPassword" class="form-input" placeholder="Confirm new password"
                        style="width: 100%; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 15px;">
                </div>
                <div id="editProfileError" style="color: var(--danger); font-size: 13px; text-align: center; display: none; margin-bottom: 12px;">
                    <i class="fas fa-exclamation-circle"></i> <span id="editProfileErrorText"></span>
                </div>
            </div>
            <div class="modal-footer" style="flex-direction: column; gap: 10px;">
                <button class="btn-primary" onclick="saveProfileChanges()" style="width: 100%;">
                    <i class="fas fa-save"></i> Save Changes
                </button>
                <button class="btn-secondary" onclick="closeEditProfileModal()" style="width: 100%;">
                    Cancel
                </button>
            </div>
        </div>
    `;
    
    document.body.appendChild(modal);
}

function closeEditProfileModal() {
    const modal = document.getElementById('editProfileModal');
    if (modal) modal.remove();
}

async function saveProfileChanges() {
    const name = document.getElementById('editName').value.trim();
    const currentPassword = document.getElementById('currentPassword').value;
    const newPassword = document.getElementById('newPassword').value;
    const confirmNewPassword = document.getElementById('confirmNewPassword').value;
    
    const errorDiv = document.getElementById('editProfileError');
    const errorText = document.getElementById('editProfileErrorText');
    
    // Validate
    if (!name) {
        errorText.textContent = 'Please enter your name';
        errorDiv.style.display = 'block';
        return;
    }
    
    if (!currentPassword) {
        errorText.textContent = 'Current password is required';
        errorDiv.style.display = 'block';
        return;
    }
    
    if (newPassword && newPassword.length < 6) {
        errorText.textContent = 'New password must be at least 6 characters';
        errorDiv.style.display = 'block';
        return;
    }
    
    if (newPassword && newPassword !== confirmNewPassword) {
        errorText.textContent = 'New passwords do not match';
        errorDiv.style.display = 'block';
        return;
    }
    
    try {
        // Re-authenticate user
        const credential = firebase.auth.EmailAuthProvider.credential(
            currentUser.email,
            currentPassword
        );
        await auth.currentUser.reauthenticateWithCredential(credential);
        
        // Update name in Firestore
        await db.collection('users').doc(currentUser.uid).update({
            name: name
        });
        
        // Update password if provided
        if (newPassword) {
            await auth.currentUser.updatePassword(newPassword);
        }
        
        // Update current user object
        currentUser.name = name;
        
        // Update UI
        updateUserInfoDisplay();
        
        closeEditProfileModal();
        showToast('Profile updated successfully!', 'success');
        
    } catch (error) {
        console.error('Profile update error:', error);
        let errorMsg = 'Failed to update profile';
        if (error.code === 'auth/wrong-password') {
            errorMsg = 'Current password is incorrect';
        } else if (error.code === 'auth/weak-password') {
            errorMsg = 'New password is too weak';
        } else if (error.message) {
            errorMsg = error.message;
        }
        errorText.textContent = errorMsg;
        errorDiv.style.display = 'block';
    }
}

// Make functions available globally
window.payguard = {
    showView,
    initiatePayment,
    completePayment,
    transactionHistory,
    currentUser,
    showEditProfileModal,
    saveProfileChanges,
    closeEditProfileModal
};

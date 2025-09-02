#!/bin/bash
# ==============================================================================
# Wazuh Active Response - Nginx Deny IP (con supporto per subnet CIDR)
# Versione: 10.1 (Fixed grepcidr compatibility + IP Counter)
# Autore: Francesco Cavaliere @ gmail.com
#
# Descrizione:
# Questo script viene eseguito da Wazuh per aggiungere un indirizzo IP
# a una lista di blocco utilizzata da Nginx.
# Prima di aggiungere l'IP, controlla se questo è già bloccato,
# sia singolarmente sia come parte di una subnet CIDR già esistente,
# per evitare duplicati.
# ==============================================================================

# --- CONFIGURAZIONE ---
LOG_FILE="/var/ossec/logs/active-responses.log"
DENY_LIST="/var/log/nginx/deny_list.txt"
COUNTER_FILE="/tmp/nginx_ip_counters.txt"
RELOADED_IPS_FILE="/var/ossec/logs/nginx_reloaded_ips.log"
COUNTER_THRESHOLD=7
COUNTER_TIMEOUT=90

# --- FUNZIONI ---
# Funzione per scrivere messaggi di log standardizzati.
log_message() {
    # Formato: YYYY/MM/DD HH:MM:SS [PID] Messaggio
    echo "$(date '+%Y/%m/%d %H:%M:%S') [$] $1" >> "${LOG_FILE}"
}

# Funzione per gestire il contatore degli IP
manage_ip_counter() {
    local ip="$1"
    local current_time=$(date +%s)
    local temp_file="${COUNTER_FILE}.tmp"
    local counter=1
    local should_reload=false
    
    # Controlla se questo IP ha già causato un reload in passato
    if grep -q "^${ip}$" "${RELOADED_IPS_FILE}" 2>/dev/null; then
        log_message "CONTATORE: IP ${ip} già processato in passato con reload. Ignorato permanentemente."
        return 0
    fi
    
    # Crea il file contatori se non esiste
    touch "${COUNTER_FILE}"
    
    # Pulisce i contatori scaduti e aggiorna quello corrente
    while IFS='|' read -r stored_ip timestamp count || [[ -n "$stored_ip" ]]; do
        if [[ -n "$stored_ip" ]]; then
            # Calcola l'età dell'entry
            local age=$((current_time - timestamp))
            
            if [[ "$stored_ip" == "$ip" ]]; then
                # IP trovato: incrementa contatore se non scaduto
                if [[ $age -le $COUNTER_TIMEOUT ]]; then
                    counter=$((count + 1))
                    echo "${ip}|${timestamp}|${counter}" >> "${temp_file}"
                    log_message "CONTATORE: IP ${ip} raggiunto ${counter} volte in ${age}s"
                    
                    if [[ $counter -ge $COUNTER_THRESHOLD ]]; then
                        should_reload=true
                        log_message "SOGLIA RAGGIUNTA: IP ${ip} ha raggiunto ${counter} tentativi. Ricarico Nginx."
                    fi
                else
                    log_message "CONTATORE: Entry per IP ${ip} scaduto dopo ${age}s. Rimosso."
                fi
            else
                # Altri IP: mantieni solo se non scaduti
                if [[ $age -le $COUNTER_TIMEOUT ]]; then
                    echo "${stored_ip}|${timestamp}|${count}" >> "${temp_file}"
                fi
            fi
        fi
    done < "${COUNTER_FILE}"
    
    # Se l'IP non era presente, aggiungilo
    if [[ $counter -eq 1 ]]; then
        echo "${ip}|${current_time}|1" >> "${temp_file}"
        log_message "CONTATORE: Nuovo IP ${ip} aggiunto al tracking (1/5)"
    fi
    
    # Sostituisci il file originale
    mv "${temp_file}" "${COUNTER_FILE}" 2>/dev/null || rm -f "${temp_file}"
    
    # Ricarica Nginx se necessario
    if [[ "$should_reload" == true ]]; then
        if systemctl reload nginx 2>/dev/null; then
            log_message "NGINX: Ricaricamento completato con successo"
            
            # Aggiunge l'IP alla lista permanente di IP già processati
            touch "${RELOADED_IPS_FILE}"
            echo "${ip}" >> "${RELOADED_IPS_FILE}"
            log_message "PERMANENTE: IP ${ip} aggiunto alla lista di IP già processati"
            
            # Rimuovi l'IP dal contatore attivo
            grep -v "^${ip}|" "${COUNTER_FILE}" > "${temp_file}" 2>/dev/null
            mv "${temp_file}" "${COUNTER_FILE}" 2>/dev/null || rm -f "${temp_file}"
        else
            log_message "NGINX: ERRORE durante il ricaricamento"
        fi
    fi
}

# --- SCRIPT PRINCIPALE ---
log_message "--- Inizio Esecuzione Script (v10.1 - Fixed grepcidr compatibility) ---"

# 1. Verifica delle dipendenze necessarie
if ! command -v jq &> /dev/null || ! command -v grepcidr &> /dev/null; then
    log_message "ERRORE CRITICO: Le dipendenze 'jq' o 'grepcidr' non sono installate."
    log_message "--- Fine Esecuzione Script (Fallimento) ---"
    exit 1
fi

# 2. Lettura sicura dell'input JSON da Wazuh con un timeout
JSON_INPUT=$(timeout 2 cat)
if [[ -z "${JSON_INPUT}" ]]; then
    log_message "ERRORE CRITICO: Timeout o input vuoto. Nessun dato ricevuto da Wazuh."
    log_message "--- Fine Esecuzione Script (Fallimento) ---"
    exit 1
fi

log_message "Input JSON ricevuto. Procedo con l'analisi."

# 3. Estrazione dell'indirizzo IP sorgente dal JSON
SRCIP=$(echo "${JSON_INPUT}" | jq -r '.parameters.alert.data.srcip')
log_message "Tentativo di estrazione IP con jq. Risultato: '${SRCIP}'"

# 4. Validazione dell'IP estratto
IP_REGEX="^([0-9]{1,3}\.){3}[0-9]{1,3}$"
if [[ -n "${SRCIP}" && "${SRCIP}" != "null" && "${SRCIP}" =~ ${IP_REGEX} ]]; then
    
    # 4a. Controllo di sicurezza per non bloccare IP privati o di loopback
    PRIVATE_IP_REGEX="^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.)"
    if [[ ${SRCIP} =~ ${PRIVATE_IP_REGEX} ]]; then
        log_message "SICUREZZA: L'IP '${SRCIP}' è un IP privato/loopback. Blocco annullato."
    else
        log_message "IP '${SRCIP}' pubblico e valido. Procedo con il controllo."
        
        # 4b. Verifica dei permessi di scrittura sul file di deny
        if [ ! -w "${DENY_LIST}" ]; then
            log_message "ERRORE CRITICO: Permesso negato per scrivere su ${DENY_LIST}."
            exit 1
        fi
        
        # 5. LOGICA DI CONTROLLO PRINCIPALE
        # Estrae tutti gli IP e le subnet (pattern CIDR) dal file di deny,
        # creando una lista pulita che grepcidr può processare.
        PATTERNS=$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(\/[0-9]{1,2})?' "${DENY_LIST}")
        
        # Controlla se l'IP è già coperto da una delle regole esistenti
        # Nota: rimossa l'opzione -q non supportata, output reindirizzato a /dev/null
        if echo "${SRCIP}" | grepcidr -f <(echo "${PATTERNS}") > /dev/null 2>&1; then
            log_message "Azione Saltata: L'IP '${SRCIP}' è già coperto da una regola esistente in ${DENY_LIST}."
            
            # Controlla se questo IP specifico (non subnet) è nel deny_list per gestire il contatore
            if grep -q "deny ${SRCIP};" "${DENY_LIST}"; then
                log_message "IP specifico ${SRCIP} trovato nella deny list. Aggiorno contatore."
                manage_ip_counter "${SRCIP}" "false"
            else
                log_message "IP ${SRCIP} coperto da subnet. Contatore non necessario."
            fi
        else
            # Se l'IP non è coperto da alcuna regola, lo aggiunge al file
            echo "deny ${SRCIP};" >> "${DENY_LIST}"
            log_message "SUCCESSO: Aggiunto IP ${SRCIP} alla deny list."
            
            # Inizializza il contatore per questo nuovo IP
            manage_ip_counter "${SRCIP}" "true"
        fi
    fi
else
    log_message "ERRORE: L'IP estratto ('${SRCIP}') non è valido o non è stato trovato nel JSON."
fi

log_message "--- Fine Esecuzione Script ---"
exit 0

package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"kestrel/internal/config"
)

const maskedSecret = "********"

func secretConfigKey(key string) bool {
	switch strings.ToLower(key) {
	case "api_key", "apikey", "password", "secret", "client_secret", "app_secret", "token", "bot_token", "app_token", "verify_token", "encoding_aes_key", "authorization", "auth_header_value", "authheadervalue", "x-api-key":
		return true
	}
	return false
}

func configSecretSnapshot(cfg *config.Config) GetConfigResponse {
	return GetConfigResponse{AI: cfg.AI, OpenAI: cfg.OpenAI, Vision: cfg.Vision, FOFA: cfg.FOFA,
		ZoomEye: cfg.ZoomEye, Quake: cfg.Quake, Shodan: cfg.Shodan, MCP: cfg.MCP,
		Hitl: cfg.Hitl, Knowledge: cfg.Knowledge, Robots: cfg.Robots}
}

func jsonSecretTree(value interface{}) (interface{}, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var tree interface{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	err = decoder.Decode(&tree)
	return tree, err
}

// transformSecretTree masks a detached response or restores a submitted marker
// from the same configuration path. It never changes the live configuration.
func transformSecretTree(tree, current interface{}, restoring bool) error {
	switch node := tree.(type) {
	case map[string]interface{}:
		previous, _ := current.(map[string]interface{})
		for key, value := range node {
			text, isString := value.(string)
			if secretConfigKey(key) && isString {
				if !restoring && text != "" {
					node[key] = maskedSecret
				}
				if restoring && text == maskedSecret {
					stored, ok := previous[key].(string)
					if !ok || stored == "" {
						return fmt.Errorf("field %s has no saved credentials, please enter a new value", key)
					}
					node[key] = stored
				}
				continue
			}
			if err := transformSecretTree(value, previous[key], restoring); err != nil {
				return err
			}
		}
	case []interface{}:
		previous, _ := current.([]interface{})
		for i, value := range node {
			var stored interface{}
			if i < len(previous) {
				stored = previous[i]
			}
			// Named entries can be reordered without moving secrets between them.
			if entry, ok := value.(map[string]interface{}); ok {
				for _, identity := range []string{"id", "name"} {
					if id, ok := entry[identity].(string); ok && id != "" {
						stored = nil
						for _, candidate := range previous {
							if old, ok := candidate.(map[string]interface{}); ok && old[identity] == id {
								stored = old
								break
							}
						}
						break
					}
				}
			}
			if err := transformSecretTree(value, stored, restoring); err != nil {
				return err
			}
		}
	}
	return nil
}

func maskedJSONValue(value interface{}) (interface{}, error) {
	tree, err := jsonSecretTree(value)
	if err != nil {
		return nil, err
	}
	if err := transformSecretTree(tree, nil, false); err != nil {
		return nil, err
	}
	return tree, nil
}

func restoreJSONSecrets(request, current interface{}) error {
	tree, err := jsonSecretTree(request)
	if err != nil {
		return err
	}
	previous, err := jsonSecretTree(current)
	if err != nil {
		return err
	}
	if err := transformSecretTree(tree, previous, true); err != nil {
		return err
	}
	raw, err := json.Marshal(tree)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, request)
}

func maskedConfigResponse(response GetConfigResponse) (interface{}, error) {
	return maskedJSONValue(response)
}

func restoreConfigRequestSecrets(request interface{}, cfg *config.Config) error {
	update, isUpdate := request.(*UpdateConfigRequest)
	mainKeyMasked := isUpdate && update.OpenAI != nil && update.OpenAI.APIKey == maskedSecret
	if err := restoreJSONSecrets(request, configSecretSnapshot(cfg)); err != nil {
		return err
	}
	if mainKeyMasked && update.AI != nil {
		id := config.NormalizeAIChannelID(update.AI.DefaultChannel)
		if channel, ok := update.AI.Channels[id]; ok {
			update.OpenAI.APIKey = channel.APIKey
		}
	}
	return nil
}

func (h *ConfigHandler) resolveProbeSecret(key, channelID, baseURL, scope string) (string, error) {
	if key != maskedSecret {
		return key, nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if channelID != "" {
		if ch, ok := h.config.AI.Channels[channelID]; ok && ch.APIKey != "" {
			return ch.APIKey, nil
		}
		return "", fmt.Errorf("channel has no saved credentials, please enter an API Key")
	}
	var scoped string
	switch scope {
	case "vision":
		scoped = h.config.Vision.APIKey
	case "hitlAudit":
		scoped = h.config.Hitl.AuditModel.APIKey
	case "knowledgeEmbedding":
		scoped = h.config.Knowledge.Embedding.APIKey
	case "openai":
		scoped = h.config.OpenAI.APIKey
	case "":
	default:
		return "", fmt.Errorf("unknown credential scope")
	}
	if scope != "" {
		if scoped == "" {
			scoped = h.config.OpenAI.APIKey
		}
		if scoped != "" {
			return scoped, nil
		}
		return "", fmt.Errorf("no saved API Key")
	}
	keys := map[string]bool{}
	add := func(url, secret string) {
		if strings.TrimRight(url, "/") == strings.TrimRight(baseURL, "/") && secret != "" {
			keys[secret] = true
		}
	}
	add(h.config.OpenAI.BaseURL, h.config.OpenAI.APIKey)
	for _, ch := range h.config.AI.Channels {
		add(ch.BaseURL, ch.APIKey)
	}
	add(h.config.Hitl.AuditModel.BaseURL, h.config.Hitl.AuditModel.APIKey)
	add(h.config.Vision.BaseURL, h.config.Vision.APIKey)
	add(h.config.Knowledge.Embedding.BaseURL, h.config.Knowledge.Embedding.APIKey)
	add(h.config.Knowledge.Retrieval.Rerank.BaseURL, h.config.Knowledge.Retrieval.Rerank.APIKey)
	if len(keys) == 1 {
		for secret := range keys {
			return secret, nil
		}
	}
	return "", fmt.Errorf("unable to uniquely identify a saved credential, please select a channel or enter an API Key")
}

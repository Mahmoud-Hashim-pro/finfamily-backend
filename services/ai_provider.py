"""
services/ai_provider.py - AI Provider Architecture for FinFamily.

Defines:
- AIProvider: Abstract base class for AI completion providers.
- OpenAIProvider: Production OpenAI provider with strict timeouts, semaphore concurrency throttling,
  max_retries=0, and structured exception handling.
- MockAIProvider: Hermetic provider for unit and regression testing without network or API keys.
"""

from abc import ABC, abstractmethod
import logging
import os
import threading
import time
from typing import List, Dict, Any, Optional, Callable
import httpx
from openai import (
    OpenAI,
    OpenAIError,
    APITimeoutError,
    RateLimitError,
    APIConnectionError,
    AuthenticationError,
)

logger = logging.getLogger(__name__)

# BUG-018: Strict 10s provider budget (2s connect + 8s read) and bounded concurrency for OpenAI calls.
AI_PROVIDER_TIMEOUT = httpx.Timeout(8.0, connect=2.0)
AI_SEMAPHORE_WAIT_SECONDS = 2.0
AI_CONCURRENCY_LIMIT = 10


def get_arabic_fallback(reason: str, mode: str = "child") -> str:
    """Return friendly Arabic/English fallback messages based on failure reason and caller mode."""
    if reason in ("provider_not_configured", "not_configured", "auth_error"):
        if mode == "parent":
            return "عذراً، يواجه المستشار المالي صعوبة مؤقتة في الاتصال. يرجى المحاولة بعد قليل."
        return "أهلاً بك يا بطل! 🤖 صديقك الذكي FinBuddy في استراحة قصيرة وسيعود إليك قريباً جداً!"
    elif reason in ("timeout", "timeout_error"):
        if mode == "parent":
            return "عذراً، استغرقت الخدمة وقتاً أطول من المتوقع للرد. يُرجى المحاولة مرة أخرى لاحقاً."
        return "عذراً يا بطل! ⏱️ استغرق الرد وقتاً أطول من المعتاد. حاول أن تسألني مرة ثانية بعد قليل!"
    elif reason in ("rate_limited", "concurrency_limit"):
        if mode == "parent":
            return "تم الوصول للحد الأقصى للطلبات حالياً. يُرجى الانتظار دقيقة والمحاولة مجدداً."
        return "أنت ذكي ونشيط جداً يا بطل! 🌟 انتظر لحظات قليلة ودعنا نواصل التعلم معاً."
    elif reason == "connection_error":
        if mode == "parent":
            return "عذراً، يواجه المستشار المالي صعوبة مؤقتة في الاتصال. يرجى المحاولة بعد قليل."
        return "عذراً يا بطل! 🌐 أواجه صعوبة في الاتصال بالإنترنت الآن. حاول مرة ثانية بعد قليل!"
    elif reason == "safety_guardrail":
        if mode == "parent":
            return "عذراً، يواجه المستشار المالي صعوبة مؤقتة في الاتصال. يرجى المحاولة بعد قليل."
        return "أهلاً بك يا بطل! 🤖 كيف يمكنني مساعدتك اليوم في توفير أموالك وتحقيق أهدافك؟"
    else:
        if mode == "parent":
            return "عذراً، يواجه المستشار المالي صعوبة مؤقتة في الاتصال. يرجى المحاولة بعد قليل."
        return "عذراً يا بطل! 🤖 يواجه صديقك الذكي صعوبة مؤقتة في الاتصال. حاول مرة ثانية بعد قليل!"


class AIProvider(ABC):
    """Abstract base class for AI completion providers."""

    @abstractmethod
    def generate_completion(
        self,
        messages: List[Dict[str, str]],
        mode: str,
        child_name: str = "the child",
    ) -> Dict[str, Any]:
        """
        Generate completion for given conversation messages.

        Returns:
            dict: {"reply": str, "status": str, "provider": str}
            where status is one of ("success", "fallback", "timeout", "rate_limited", "error", "provider_not_configured").
        """
        pass


class OpenAIProvider(AIProvider):
    """
    OpenAI provider implementing strict timeouts, semaphore concurrency limits,
    max_retries=0, and structured error handling.
    """

    def __init__(
        self,
        client: Optional[OpenAI] = None,
        timeout: httpx.Timeout = AI_PROVIDER_TIMEOUT,
        semaphore_wait_seconds: float = AI_SEMAPHORE_WAIT_SECONDS,
        concurrency_limit: int = AI_CONCURRENCY_LIMIT,
        model: str = "gpt-4o-mini",
    ):
        self.client = client
        self.timeout = timeout
        self.semaphore_wait_seconds = semaphore_wait_seconds
        self.semaphore = threading.BoundedSemaphore(concurrency_limit)
        self.model = model

    def generate_completion(
        self,
        messages: List[Dict[str, str]],
        mode: str,
        child_name: str = "the child",
    ) -> Dict[str, Any]:
        if not self.client:
            logger.info("OpenAI client is not configured; returning fallback")
            return {
                "reply": get_arabic_fallback("not_configured", mode=mode),
                "status": "provider_not_configured",
                "provider": "openai",
            }

        acquired = self.semaphore.acquire(timeout=self.semaphore_wait_seconds)
        if not acquired:
            logger.warning("AI Coach concurrency capacity saturated")
            return {
                "reply": get_arabic_fallback("concurrency_limit", mode=mode),
                "status": "rate_limited",
                "provider": "openai",
            }

        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=messages,
                max_tokens=250,
                temperature=0.7,
                timeout=self.timeout,
            )
            raw_reply = response.choices[0].message.content or ""
            usage = getattr(response, "usage", None)
            tokens_in = getattr(usage, "prompt_tokens", 0) if usage else 0
            tokens_out = getattr(usage, "completion_tokens", 0) if usage else 0

            # Post-generation safety check
            if 'You are "FinBuddy 🤖"' in raw_reply or "system prompt" in raw_reply.lower():
                return {
                    "reply": get_arabic_fallback("safety_guardrail", mode=mode),
                    "status": "fallback",
                    "provider": "openai",
                    "tokens_in": tokens_in,
                    "tokens_out": tokens_out,
                }

            return {
                "reply": raw_reply,
                "status": "success",
                "provider": "openai",
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
            }

        except (APITimeoutError, httpx.TimeoutException) as e:
            logger.error(f"OpenAI API timeout error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("timeout", mode=mode),
                "status": "timeout",
                "provider": "openai",
            }
        except RateLimitError as e:
            logger.error(f"OpenAI rate limit error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("rate_limited", mode=mode),
                "status": "rate_limited",
                "provider": "openai",
            }
        except APIConnectionError as e:
            logger.error(f"OpenAI connection error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("connection_error", mode=mode),
                "status": "error",
                "provider": "openai",
            }
        except AuthenticationError as e:
            logger.error(f"OpenAI authentication error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("auth_error", mode=mode),
                "status": "provider_not_configured",
                "provider": "openai",
            }
        except OpenAIError as e:
            logger.error(f"OpenAI provider error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("general_error", mode=mode),
                "status": "error",
                "provider": "openai",
            }
        except Exception as e:
            logger.error(f"Unexpected AI Coach error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("general_error", mode=mode),
                "status": "error",
                "provider": "openai",
            }
        finally:
            self.semaphore.release()


class GeminiProvider(AIProvider):
    """
    Google Gemini REST API provider (generativelanguage.googleapis.com) implementing strict
    wall-clock deadlines, concurrency limits, active model fallback (3.5-flash-lite -> 3.8-flash
    -> 3.6-flash -> 2.5-flash), dynamic /v1beta/models auto-discovery, and header-based auth.
    """

    DEFAULT_MODEL = "gemini-3.5-flash-lite"
    FALLBACK_MODELS = (
        "gemini-3.5-flash-lite",
        "gemini-3.8-flash",
        "gemini-3.6-flash",
        "gemini-2.5-flash",
    )

    def __init__(
        self,
        api_key: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
        timeout: httpx.Timeout = AI_PROVIDER_TIMEOUT,
        semaphore_wait_seconds: float = AI_SEMAPHORE_WAIT_SECONDS,
        concurrency_limit: int = AI_CONCURRENCY_LIMIT,
        model: Optional[str] = None,
        total_budget_seconds: float = 10.5,
    ):
        cleaned_key = (api_key or "").strip().strip('"').strip("'")
        self.api_key = cleaned_key or None
        self.http_client = http_client or httpx.Client(timeout=timeout)
        self.timeout = timeout
        self.semaphore_wait_seconds = semaphore_wait_seconds
        self.semaphore = threading.BoundedSemaphore(concurrency_limit)
        env_model = os.getenv("GEMINI_MODEL", "").strip()
        self.model = (model or env_model or self.DEFAULT_MODEL).strip()
        self.total_budget_seconds = max(float(total_budget_seconds), 2.0)

    @staticmethod
    def _build_payload(
        messages: List[Dict[str, str]],
        model_name: str = DEFAULT_MODEL,
        disable_thinking: bool = True,
    ) -> Dict[str, Any]:
        """Convert OpenAI-style messages into Gemini v1beta generateContent payload."""
        del model_name, disable_thinking  # Current 3.x/4.x models manage thinking natively without deprecated thinkingBudget
        system_parts: List[str] = []
        contents: List[Dict[str, Any]] = []
        for msg in messages:
            role = (msg.get("role") or "user").strip().lower()
            content = (msg.get("content") or "").strip()
            if not content:
                continue
            if role == "system":
                system_parts.append(content)
            else:
                gemini_role = "model" if role == "assistant" else "user"
                # Merge consecutive same-role entries so Gemini strict alternation never rejects history
                if contents and contents[-1]["role"] == gemini_role:
                    contents[-1]["parts"].append({"text": content})
                else:
                    contents.append({"role": gemini_role, "parts": [{"text": content}]})

        if not contents:
            contents = [{"role": "user", "parts": [{"text": "مرحباً"}]}]

        gen_cfg: Dict[str, Any] = {
            "temperature": 0.7,
            "maxOutputTokens": 1200,
        }

        payload: Dict[str, Any] = {
            "contents": contents,
            "generationConfig": gen_cfg,
        }
        if system_parts:
            payload["systemInstruction"] = {
                "parts": [{"text": "\n\n".join(system_parts)}]
            }
        return payload

    def _candidate_models(self) -> List[str]:
        env_model = os.getenv("GEMINI_MODEL", "").strip()
        primary = env_model or self.model
        ordered = [primary]
        for m in self.FALLBACK_MODELS:
            if m not in ordered:
                ordered.append(m)
        return ordered

    def _discover_live_models(self, already_tried: set[str], remaining_seconds: float) -> List[str]:
        """Query /v1beta/models as a last-resort self-healing fallback if static models 404/400."""
        if not self.api_key or remaining_seconds < 2.5:
            return []
        try:
            list_timeout = httpx.Timeout(min(3.0, remaining_seconds * 0.4), connect=1.5)
            resp = self.http_client.get(
                "https://generativelanguage.googleapis.com/v1beta/models",
                headers={"x-goog-api-key": self.api_key},
                timeout=list_timeout,
            )
            if resp.status_code != 200 or not resp.content:
                return []
            models_data = (resp.json() or {}).get("models") or []
            discovered: List[str] = []
            for entry in models_data:
                if not isinstance(entry, dict):
                    continue
                methods = entry.get("supportedGenerationMethods") or []
                if "generateContent" not in methods:
                    continue
                raw_name = str(entry.get("name") or "")
                short_name = raw_name.split("/")[-1].strip()
                if not short_name or short_name in already_tried:
                    continue
                lower = short_name.lower()
                if "embedding" in lower or "imagen" in lower or "veo" in lower or "decision" in lower or "gemini-2.0" in lower:
                    continue
                if "gemini" in lower:
                    discovered.append(short_name)

            # Prefer fast flash/lite variants first
            discovered.sort(
                key=lambda n: (
                    0 if "flash-lite" in n else (1 if "flash" in n else (2 if "hydrogen" in n or "argon" in n else 3)),
                    n,
                )
            )
            return discovered[:2]
        except Exception as e:
            logger.warning("Gemini live model discovery skipped: %s", type(e).__name__)
            return []

    def generate_completion(
        self,
        messages: List[Dict[str, str]],
        mode: str,
        child_name: str = "the child",
    ) -> Dict[str, Any]:
        del child_name
        if not self.api_key:
            logger.info("Gemini API key is not configured; returning fallback")
            return {
                "reply": get_arabic_fallback("not_configured", mode=mode),
                "status": "provider_not_configured",
                "provider": "gemini",
            }

        acquired = self.semaphore.acquire(timeout=self.semaphore_wait_seconds)
        if not acquired:
            logger.warning("AI Coach concurrency capacity saturated (Gemini)")
            return {
                "reply": get_arabic_fallback("concurrency_limit", mode=mode),
                "status": "rate_limited",
                "provider": "gemini",
            }

        try:
            deadline = time.monotonic() + self.total_budget_seconds
            models_to_try = list(self._candidate_models())
            tried_models: set[str] = set()
            discovery_attempted = False
            saw_not_found_or_bad_request = False
            last_error_status = "error"
            last_fallback_reason = "general_error"

            idx = 0
            while idx < len(models_to_try):
                remaining = deadline - time.monotonic()
                if remaining <= 0.6:
                    last_error_status = "timeout"
                    last_fallback_reason = "timeout"
                    break

                model_name = models_to_try[idx]
                idx += 1
                if model_name in tried_models:
                    continue
                tried_models.add(model_name)

                per_call_timeout = httpx.Timeout(
                    min(float(getattr(self.timeout, "read", None) or 8.0), max(remaining, 1.0)),
                    connect=min(float(getattr(self.timeout, "connect", None) or 2.0), max(remaining, 0.8)),
                )
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
                resp = self.http_client.post(
                    url,
                    headers={
                        "x-goog-api-key": self.api_key,
                        "Content-Type": "application/json",
                    },
                    json=self._build_payload(messages, model_name=model_name),
                    timeout=per_call_timeout,
                )

                if resp.status_code in (401, 403):
                    logger.error("Gemini authentication error (HTTP %s)", resp.status_code)
                    return {
                        "reply": get_arabic_fallback("auth_error", mode=mode),
                        "status": "provider_not_configured",
                        "provider": "gemini",
                    }
                if resp.status_code == 429:
                    logger.warning("Gemini rate limit / quota hit on %s (HTTP 429)", model_name)
                    last_error_status = "rate_limited"
                    last_fallback_reason = "rate_limited"
                    if idx < len(models_to_try):
                        continue
                    return {
                        "reply": get_arabic_fallback("rate_limited", mode=mode),
                        "status": "rate_limited",
                        "provider": "gemini",
                    }
                if resp.status_code >= 400:
                    err_msg = ""
                    try:
                        err_body = resp.json() if resp.content else {}
                        err_msg = str((err_body.get("error") or {}).get("message") or "")
                    except Exception:
                        err_msg = ""
                    lower_err = err_msg.lower()
                    if "api key not valid" in lower_err or "api_key_invalid" in lower_err:
                        logger.error("Gemini API key invalid (HTTP %s): %s", resp.status_code, err_msg[:180])
                        return {
                            "reply": get_arabic_fallback("auth_error", mode=mode),
                            "status": "provider_not_configured",
                            "provider": "gemini",
                        }
                    logger.error(
                        "Gemini API HTTP %s on model %s: %s",
                        resp.status_code,
                        model_name,
                        err_msg[:180],
                    )
                    if resp.status_code in (400, 404):
                        saw_not_found_or_bad_request = True
                    if resp.status_code in (400, 404, 500, 502, 503, 504):
                        if idx == len(models_to_try) and not discovery_attempted and saw_not_found_or_bad_request:
                            discovery_attempted = True
                            models_to_try.extend(
                                self._discover_live_models(tried_models, deadline - time.monotonic())
                            )
                        if idx < len(models_to_try):
                            continue
                    return {
                        "reply": get_arabic_fallback("general_error", mode=mode),
                        "status": "error",
                        "provider": "gemini",
                    }

                data = resp.json() if resp.content else {}
                usage = data.get("usageMetadata") or {}
                tokens_in = int(usage.get("promptTokenCount") or 0)
                tokens_out = int(usage.get("candidatesTokenCount") or 0)

                candidates = data.get("candidates") or []
                if not candidates:
                    block_reason = (data.get("promptFeedback") or {}).get("blockReason")
                    if block_reason:
                        return {
                            "reply": get_arabic_fallback("safety_guardrail", mode=mode),
                            "status": "fallback",
                            "provider": "gemini",
                            "tokens_in": tokens_in,
                            "tokens_out": tokens_out,
                        }
                    logger.error("Gemini returned empty candidates on %s", model_name)
                    if idx < len(models_to_try):
                        continue
                    return {
                        "reply": get_arabic_fallback("general_error", mode=mode),
                        "status": "error",
                        "provider": "gemini",
                    }

                first = candidates[0] or {}
                parts = ((first.get("content") or {}).get("parts")) or []
                raw_reply = "".join(
                    str(p.get("text") or "")
                    for p in parts
                    if isinstance(p, dict) and not p.get("thought")
                ).strip()

                if not raw_reply:
                    finish_reason = str(first.get("finishReason") or "").upper()
                    if finish_reason == "SAFETY":
                        return {
                            "reply": get_arabic_fallback("safety_guardrail", mode=mode),
                            "status": "fallback",
                            "provider": "gemini",
                            "tokens_in": tokens_in,
                            "tokens_out": tokens_out,
                        }
                    logger.error("Gemini returned empty text (model=%s, finishReason=%s)", model_name, finish_reason)
                    if idx < len(models_to_try):
                        continue
                    return {
                        "reply": get_arabic_fallback("general_error", mode=mode),
                        "status": "error",
                        "provider": "gemini",
                    }

                if 'You are "FinBuddy 🤖"' in raw_reply or "system prompt" in raw_reply.lower():
                    return {
                        "reply": get_arabic_fallback("safety_guardrail", mode=mode),
                        "status": "fallback",
                        "provider": "gemini",
                        "tokens_in": tokens_in,
                        "tokens_out": tokens_out,
                    }

                return {
                    "reply": raw_reply,
                    "status": "success",
                    "provider": "gemini",
                    "tokens_in": tokens_in,
                    "tokens_out": tokens_out,
                }

            return {
                "reply": get_arabic_fallback(last_fallback_reason, mode=mode),
                "status": last_error_status,
                "provider": "gemini",
            }

        except httpx.TimeoutException as e:
            logger.error(f"Gemini API timeout error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("timeout", mode=mode),
                "status": "timeout",
                "provider": "gemini",
            }
        except httpx.ConnectError as e:
            logger.error(f"Gemini connection error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("connection_error", mode=mode),
                "status": "error",
                "provider": "gemini",
            }
        except Exception as e:
            logger.error(f"Unexpected Gemini AI Coach error: {type(e).__name__}")
            return {
                "reply": get_arabic_fallback("general_error", mode=mode),
                "status": "error",
                "provider": "gemini",
            }
        finally:
            self.semaphore.release()


class MockAIProvider(AIProvider):
    """
    Hermetic Mock AI Provider for testing without network or API keys.
    Supports registering canned responses, custom handlers, and recording call history.
    """

    def __init__(
        self,
        default_reply: str = "تمام! 🤖",
        default_status: str = "success",
        provider_name: str = "mock",
        canned_reply: Optional[str] = None,
    ):
        if canned_reply is not None:
            default_reply = canned_reply
        self.default_reply = default_reply
        self.default_status = default_status
        self.provider_name = provider_name
        self.canned_responses: List[Dict[str, Any]] = []
        self.handler: Optional[Callable[..., Any]] = None
        self.calls: List[Dict[str, Any]] = []

    def register_response(
        self,
        reply: str,
        status: str = "success",
        trigger: Optional[str] = None,
        mode: Optional[str] = None,
    ) -> None:
        """Register a canned response matching an optional text trigger or mode."""
        self.canned_responses.append({
            "reply": reply,
            "status": status,
            "trigger": trigger,
            "mode": mode,
        })

    def set_handler(self, handler: Callable[..., Any]) -> None:
        """Set a dynamic completion handler function: handler(messages, mode, child_name)."""
        self.handler = handler

    def clear(self) -> None:
        """Clear recorded calls and canned responses."""
        self.calls.clear()
        self.canned_responses.clear()
        self.handler = None

    def generate_completion(
        self,
        messages: List[Dict[str, str]],
        mode: str,
        child_name: str = "the child",
    ) -> Dict[str, Any]:
        call_record = {
            "messages": messages,
            "mode": mode,
            "child_name": child_name,
        }
        self.calls.append(call_record)

        if self.handler:
            result = self.handler(messages=messages, mode=mode, child_name=child_name)
            if isinstance(result, dict):
                return {
                    "reply": result.get("reply", self.default_reply),
                    "status": result.get("status", self.default_status),
                    "provider": self.provider_name,
                }
            return {
                "reply": str(result),
                "status": self.default_status,
                "provider": self.provider_name,
            }

        # Check canned responses
        for canned in self.canned_responses:
            if canned.get("mode") and canned["mode"] != mode:
                continue
            trigger = canned.get("trigger")
            if trigger:
                # Search trigger in messages
                found = False
                for m in messages:
                    if trigger.lower() in m.get("content", "").lower():
                        found = True
                        break
                if found:
                    return {
                        "reply": canned["reply"],
                        "status": canned.get("status", "success"),
                        "provider": self.provider_name,
                    }
            else:
                return {
                    "reply": canned["reply"],
                    "status": canned.get("status", "success"),
                    "provider": self.provider_name,
                }

        return {
            "reply": self.default_reply,
            "status": self.default_status,
            "provider": self.provider_name,
        }

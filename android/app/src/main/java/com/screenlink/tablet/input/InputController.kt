package com.screenlink.tablet.input

import android.os.Build
import android.view.KeyEvent
import android.view.MotionEvent
import com.screenlink.tablet.protocol.ControlEncoders
import com.screenlink.tablet.protocol.ProtocolConstants
import com.screenlink.tablet.protocol.TouchPointerWire
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin

enum class InputMode {
    DIRECT_TOUCH,
    TRACKPAD,
    STYLUS_ONLY,
}

enum class AspectFitMode {
    FIT,
    FILL,
    NATIVE,
}

/**
 * Pixel-accurate mapping from tablet viewport touch coordinates into normalized
 * `[0..65535]` remote display coordinates under FIT (letterbox), FILL (crop), or NATIVE modes.
 */
object ViewportMapper {
    fun mapToNormalized(
        touchX: Float,
        touchY: Float,
        viewWidth: Float,
        viewHeight: Float,
        remoteWidth: Int,
        remoteHeight: Int,
        fitMode: AspectFitMode,
    ): Pair<Int, Int> {
        if (viewWidth <= 0f || viewHeight <= 0f || remoteWidth <= 0 || remoteHeight <= 0) {
            return 0 to 0
        }
        val viewAspect = viewWidth / viewHeight
        val remoteAspect = remoteWidth.toFloat() / remoteHeight.toFloat()

        var contentLeft = 0f
        var contentTop = 0f
        var contentW = viewWidth
        var contentH = viewHeight

        when (fitMode) {
            AspectFitMode.FIT -> {
                if (viewAspect > remoteAspect) {
                    contentW = viewHeight * remoteAspect
                    contentLeft = (viewWidth - contentW) / 2f
                } else {
                    contentH = viewWidth / remoteAspect
                    contentTop = (viewHeight - contentH) / 2f
                }
            }
            AspectFitMode.FILL -> {
                if (viewAspect > remoteAspect) {
                    contentH = viewWidth / remoteAspect
                    contentTop = (viewHeight - contentH) / 2f
                } else {
                    contentW = viewHeight * remoteAspect
                    contentLeft = (viewWidth - contentW) / 2f
                }
            }
            AspectFitMode.NATIVE -> {
                // Full viewport direct mapping
            }
        }

        val normX = ((touchX - contentLeft) / contentW).coerceIn(0f, 1f)
        val normY = ((touchY - contentTop) / contentH).coerceIn(0f, 1f)
        return (normX * 65535f).roundToInt().coerceIn(0, 65535) to
            (normY * 65535f).roundToInt().coerceIn(0, 65535)
    }
}

/**
 * Translates Android `MotionEvent` (touch, trackpad, active stylus with Android 13+
 * `FLAG_CANCELED` palm rejection) and `KeyEvent` into canonical ScreenLink v1 wire frames.
 */
class TabletInputController(
    private val sendInputPacket: (msgType: Int, payload: ByteArray) -> Unit,
) {
    var mode: InputMode = InputMode.DIRECT_TOUCH
    var fitMode: AspectFitMode = AspectFitMode.FIT
    var trackpadSensitivity: Float = 1.6f
    var remoteWidth: Int = 1920
    var remoteHeight: Int = 1080
    var targetIsMacOs: Boolean = false

    private var lastTrackpadX: Float = 0f
    private var lastTrackpadY: Float = 0f
    private var downTimeMs: Long = 0L
    private var movedDistance: Float = 0f

    fun handleMotionEvent(event: MotionEvent, viewWidth: Float, viewHeight: Float): Boolean {
        val toolType = if (event.pointerCount > 0) event.getToolType(0) else MotionEvent.TOOL_TYPE_FINGER
        val isStylus = toolType == MotionEvent.TOOL_TYPE_STYLUS || toolType == MotionEvent.TOOL_TYPE_ERASER

        // Android 13+ hardware palm rejection: FLAG_CANCELED cancels accidental palm contacts.
        val isPalmCanceled = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            (event.flags and MotionEvent.FLAG_CANCELED) != 0

        if (isStylus) {
            return handleStylusEvent(event, viewWidth, viewHeight, toolType, isPalmCanceled)
        }

        if (mode == InputMode.STYLUS_ONLY) {
            // Ignore finger touches while Stylus-Only drawing mode is active.
            return true
        }

        if (isPalmCanceled) {
            return true
        }

        return when (mode) {
            InputMode.DIRECT_TOUCH -> handleDirectTouch(event, viewWidth, viewHeight)
            InputMode.TRACKPAD -> handleTrackpad(event)
            InputMode.STYLUS_ONLY -> true
        }
    }

    private fun handleStylusEvent(
        event: MotionEvent,
        viewWidth: Float,
        viewHeight: Float,
        toolType: Int,
        canceled: Boolean,
    ): Boolean {
        val (nx, ny) = ViewportMapper.mapToNormalized(
            event.x, event.y, viewWidth, viewHeight, remoteWidth, remoteHeight, fitMode
        )
        val action = if (canceled) {
            5 // Cancel
        } else {
            when (event.actionMasked) {
                MotionEvent.ACTION_HOVER_MOVE, MotionEvent.ACTION_HOVER_ENTER -> 0 // Hover
                MotionEvent.ACTION_DOWN -> 1 // Down
                MotionEvent.ACTION_MOVE -> 2 // Move
                MotionEvent.ACTION_UP -> 3 // Up
                MotionEvent.ACTION_HOVER_EXIT -> 4 // Exit
                MotionEvent.ACTION_CANCEL -> 5 // Cancel
                else -> 2
            }
        }
        var toolFlags = 0
        if (toolType == MotionEvent.TOOL_TYPE_ERASER) toolFlags = toolFlags or 0x01 or 0x08
        if ((event.buttonState and MotionEvent.BUTTON_STYLUS_PRIMARY) != 0) toolFlags = toolFlags or 0x02
        if ((event.buttonState and MotionEvent.BUTTON_STYLUS_SECONDARY) != 0) toolFlags = toolFlags or 0x04

        val pressure = (event.pressure.coerceIn(0f, 1f) * 65535f).roundToInt()
        val tiltRad = event.getAxisValue(MotionEvent.AXIS_TILT)
        val orientRad = event.getAxisValue(MotionEvent.AXIS_ORIENTATION)
        val tiltDeg = Math.toDegrees(tiltRad.toDouble())
        val tiltX = (sin(orientRad.toDouble()) * tiltDeg).roundToInt().coerceIn(-90, 90)
        val tiltY = (cos(orientRad.toDouble()) * tiltDeg).roundToInt().coerceIn(-90, 90)
        val orientNorm = (((orientRad.toDouble() % (2.0 * Math.PI)) + 2.0 * Math.PI) % (2.0 * Math.PI) / (2.0 * Math.PI) * 65535.0)
            .roundToInt().coerceIn(0, 65535)

        sendInputPacket(
            ProtocolConstants.MSG_INPUT_STYLUS,
            ControlEncoders.stylus(action, toolFlags, nx, ny, pressure, tiltX, tiltY, orientNorm),
        )
        return true
    }

    private fun handleDirectTouch(event: MotionEvent, viewWidth: Float, viewHeight: Float): Boolean {
        val action = event.actionMasked
        // Two-finger vertical/horizontal scroll gesture
        if (event.pointerCount == 2 && action == MotionEvent.ACTION_MOVE && event.historySize > 0) {
            val dx = (event.x - event.getHistoricalX(0, 0)).roundToInt()
            val dy = (event.y - event.getHistoricalY(0, 0)).roundToInt()
            val (nx, ny) = ViewportMapper.mapToNormalized(
                event.x, event.y, viewWidth, viewHeight, remoteWidth, remoteHeight, fitMode
            )
            if (dx != 0 || dy != 0) {
                sendInputPacket(ProtocolConstants.MSG_INPUT_MOUSE_SCROLL, ControlEncoders.mouseScroll(dx, dy, nx, ny))
            }
            return true
        }

        // Send both multi-touch frame and single-pointer mouse click/move for universal OS support.
        val pointers = mutableListOf<TouchPointerWire>()
        for (i in 0 until event.pointerCount.coerceAtMost(32)) {
            val (nx, ny) = ViewportMapper.mapToNormalized(
                event.getX(i), event.getY(i), viewWidth, viewHeight, remoteWidth, remoteHeight, fitMode
            )
            val wireAction = when {
                action == MotionEvent.ACTION_CANCEL -> 3
                (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_POINTER_DOWN) && i == event.actionIndex -> 0
                (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_POINTER_UP) && i == event.actionIndex -> 2
                else -> 1
            }
            pointers.add(
                TouchPointerWire(
                    pointerId = event.getPointerId(i),
                    action = wireAction,
                    xNorm = nx,
                    yNorm = ny,
                    pressure = (event.getPressure(i).coerceIn(0f, 1f) * 65535f).roundToInt(),
                )
            )
        }
        if (pointers.isNotEmpty()) {
            sendInputPacket(ProtocolConstants.MSG_INPUT_TOUCH, ControlEncoders.touch(pointers))
            val primary = pointers.first()
            when (action) {
                MotionEvent.ACTION_DOWN -> {
                    sendInputPacket(ProtocolConstants.MSG_INPUT_MOUSE_MOVE, ControlEncoders.mouseMoveAbs(primary.xNorm, primary.yNorm))
                    sendInputPacket(ProtocolConstants.MSG_INPUT_MOUSE_BTN, ControlEncoders.mouseBtn(1, true, primary.xNorm, primary.yNorm))
                }
                MotionEvent.ACTION_MOVE -> {
                    sendInputPacket(ProtocolConstants.MSG_INPUT_MOUSE_MOVE, ControlEncoders.mouseMoveAbs(primary.xNorm, primary.yNorm))
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    sendInputPacket(ProtocolConstants.MSG_INPUT_MOUSE_BTN, ControlEncoders.mouseBtn(1, false, primary.xNorm, primary.yNorm))
                }
            }
        }
        return true
    }

    private fun handleTrackpad(event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                lastTrackpadX = event.x
                lastTrackpadY = event.y
                downTimeMs = event.eventTime
                movedDistance = 0f
            }
            MotionEvent.ACTION_MOVE -> {
                val dx = (event.x - lastTrackpadX) * trackpadSensitivity
                val dy = (event.y - lastTrackpadY) * trackpadSensitivity
                lastTrackpadX = event.x
                lastTrackpadY = event.y
                movedDistance += kotlin.math.abs(dx) + kotlin.math.abs(dy)
                if (event.pointerCount == 2) {
                    sendInputPacket(
                        ProtocolConstants.MSG_INPUT_MOUSE_SCROLL,
                        ControlEncoders.mouseScroll(dx.roundToInt(), dy.roundToInt(), 32768, 32768),
                    )
                } else {
                    sendInputPacket(
                        ProtocolConstants.MSG_INPUT_MOUSE_MOVE,
                        ControlEncoders.mouseMoveRel(dx.roundToInt(), dy.roundToInt()),
                    )
                }
            }
            MotionEvent.ACTION_UP -> {
                val tapDuration = event.eventTime - downTimeMs
                if (tapDuration < 220L && movedDistance < 14f) {
                    val btn = if (event.pointerCount >= 2) 2 else 1
                    sendInputPacket(ProtocolConstants.MSG_INPUT_MOUSE_BTN, ControlEncoders.mouseBtn(btn, true, 32768, 32768))
                    sendInputPacket(ProtocolConstants.MSG_INPUT_MOUSE_BTN, ControlEncoders.mouseBtn(btn, false, 32768, 32768))
                }
            }
        }
        return true
    }

    fun sendKey(hidUsage: Int, down: Boolean, modifiers: Int = 0, utf8: String = "") {
        sendInputPacket(ProtocolConstants.MSG_INPUT_KEY, ControlEncoders.key(hidUsage, down, modifiers, utf8))
    }

    fun handleAndroidKeyEvent(event: KeyEvent): Boolean {
        val down = event.action == KeyEvent.ACTION_DOWN
        val hid = androidKeyCodeToHid(event.keyCode)
        var mods = 0
        if (event.isCtrlPressed) mods = mods or if (targetIsMacOs) 0x08 else 0x01
        if (event.isShiftPressed) mods = mods or 0x02
        if (event.isAltPressed) mods = mods or 0x04
        if (event.isMetaPressed) mods = mods or if (targetIsMacOs) 0x01 else 0x08
        val unicode = event.unicodeChar
        val utf8 = if (unicode != 0 && !Character.isISOControl(unicode)) String(Character.toChars(unicode)) else ""
        if (hid != 0 || utf8.isNotEmpty()) {
            sendKey(hid, down, mods, utf8)
            return true
        }
        return false
    }

    companion object {
        fun androidKeyCodeToHid(keyCode: Int): Int = when (keyCode) {
            in KeyEvent.KEYCODE_A..KeyEvent.KEYCODE_Z -> 0x04 + (keyCode - KeyEvent.KEYCODE_A)
            in KeyEvent.KEYCODE_1..KeyEvent.KEYCODE_9 -> 0x1E + (keyCode - KeyEvent.KEYCODE_1)
            KeyEvent.KEYCODE_0 -> 0x27
            KeyEvent.KEYCODE_ENTER -> 0x28
            KeyEvent.KEYCODE_ESCAPE -> 0x29
            KeyEvent.KEYCODE_DEL -> 0x2A
            KeyEvent.KEYCODE_TAB -> 0x2B
            KeyEvent.KEYCODE_SPACE -> 0x2C
            KeyEvent.KEYCODE_DPAD_RIGHT -> 0x4F
            KeyEvent.KEYCODE_DPAD_LEFT -> 0x50
            KeyEvent.KEYCODE_DPAD_DOWN -> 0x51
            KeyEvent.KEYCODE_DPAD_UP -> 0x52
            in KeyEvent.KEYCODE_F1..KeyEvent.KEYCODE_F12 -> 0x3A + (keyCode - KeyEvent.KEYCODE_F1)
            else -> 0
        }
    }
}

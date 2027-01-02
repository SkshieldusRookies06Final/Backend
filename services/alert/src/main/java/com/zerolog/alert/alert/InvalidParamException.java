package com.zerolog.alert.alert;

/** 요청 값이 허용 값이 아니거나 비었다. 400 INVALID_PARAM이 된다(ApiErrors). */
public class InvalidParamException extends RuntimeException {

    public InvalidParamException(String message) {
        super(message);
    }
}

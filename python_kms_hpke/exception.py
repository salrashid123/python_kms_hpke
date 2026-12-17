
class InaccessibleKey(Exception):

    def __init__(self, message=None):
        if message == None:
            message = "Private Keys cannot be exported"
        super().__init__(message)